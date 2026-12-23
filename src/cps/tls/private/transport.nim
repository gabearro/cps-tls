## Shared reactor-side I/O for OpenSSL client and server streams.

import std/[nativesockets, openssl]
import cps/runtime
import cps/eventloop
import cps/io/[tcp, streams]

# Older cps-runtime versions do not own a second selector handle.
when defined(posix) and not declared(writeWaitHandle):
  from std/posix import fcntl, F_DUPFD_CLOEXEC

type
  TlsCertificateError* = object of system.IOError
    ## Peer verification rejected a certificate during the handshake.
    ## Contains no certificate, peer name, or peer-provided text.
    verifyCode*: int  ## Native X.509 verification result before teardown.
  TlsTransport* = ref object of AsyncStream
    ssl: SslPtr
    ownedCtx: SslCtx    # nil for a server's shared context
    tcpStream*: TcpStream
    alpnProto*: string  ## Negotiated ALPN protocol
    connected: bool
    connecting: CpsVoidFuture
    reader: CpsFuture[string]
    writer: CpsVoidFuture
    when defined(posix) and not declared(writeWaitHandle):
      writeFd: SocketHandle

proc onReactor(loop: EventLoop, cb: proc() {.closure.}) =
  if loop.shouldProxyToReactor():
    loop.postToEventLoop(proc() {.closure, gcsafe.} =
      {.cast(gcsafe).}: cb())
  else:
    cb()

proc writeHandle(tls: TlsTransport): SocketHandle =
  # The selector has one callback per descriptor. Give the *operation* a
  # separate handle even if SSL_write needs read readiness (or vice versa).
  when declared(writeWaitHandle):
    tls.tcpStream.writeWaitHandle()
  elif defined(posix):
    if tls.writeFd == osInvalidSocket:
      let fd = fcntl(tls.tcpStream.fd.cint, F_DUPFD_CLOEXEC, 0.cint)
      if fd < 0:
        raise newException(AsyncIoError, "Cannot register TLS socket writer")
      tls.writeFd = SocketHandle(fd)
    tls.writeFd
  else:
    tls.tcpStream.fd

proc waitReady(loop: EventLoop, fd: SocketHandle, err: cint,
               retry: proc() {.closure.}) =
  if err == SSL_ERROR_WANT_READ: loop.registerRead(fd, retry)
  else: loop.registerWrite(fd, retry)

proc closedError(): ref ConnectionClosedError =
  newException(ConnectionClosedError, "TLS stream closed")

proc shutdownWrite*(tls: TlsTransport) =
  ## Send close_notify from the reactor, leaving the read side open.
  getEventLoop().onReactor(proc() =
    if tls.connected and tls.writer == nil and not tls.tcpStream.closed:
      discard SSL_shutdown(tls.ssl)
      tls.connected = false)

proc closeTls(s: AsyncStream) =
  let tls = TlsTransport(s)
  getEventLoop().onReactor(proc() =
    if tls.ssl.isNil: return
    let reader = move(tls.reader)
    let writer = move(tls.writer)
    let connecting = move(tls.connecting)
    # A pending SSL_write must be retried with its original buffer. On
    # abort, close the transport without attempting another TLS operation.
    if tls.connected and writer == nil and not tls.tcpStream.closed:
      discard SSL_shutdown(tls.ssl)
    tls.connected = false
    SSL_free(tls.ssl)
    tls.ssl = nil
    if not tls.ownedCtx.isNil:
      SSL_CTX_free(tls.ownedCtx)
      tls.ownedCtx = nil
    when defined(posix) and not declared(writeWaitHandle):
      if tls.writeFd != osInvalidSocket:
        getEventLoop().unregister(tls.writeFd)
        tls.writeFd.close()
        tls.writeFd = osInvalidSocket
    tls.tcpStream.close()
    # User callbacks can run synchronously. Detach all registrations and
    # release native resources before notifying any pending operation.
    if connecting != nil and not connecting.finished: connecting.fail(closedError())
    if reader != nil and not reader.finished: reader.fail(closedError())
    if writer != nil and not writer.finished: writer.fail(closedError()))

proc readTls(s: AsyncStream, size: int): CpsFuture[string] =
  if size <= 0: return completedFuture("")
  let tls = TlsTransport(s)
  let fut = newCpsFuture[string]()
  fut.pinFutureRuntime()
  let loop = getEventLoop()
  var buf = newString(size)

  proc receive() =
    if tls.closed or tls.tcpStream.closed:
      if not fut.finished: fut.fail(closedError())
      return
    if fut.finished: return
    # Cancellation delivery may be queued behind a replacement read.
    if tls.reader != nil and tls.reader.isCancelled:
      tls.reader = nil
      loop.unregister(tls.tcpStream.fd)
    if tls.reader != nil or tls.connecting != nil:
      fut.fail(newException(AsyncIoError, "TLS read already in progress"))
      return
    ErrClearError()
    let ret = SSL_read(tls.ssl, addr buf[0], size.cint)
    if ret > 0:
      buf.setLen(ret)
      fut.complete(move(buf))
      return
    let err = SSL_get_error(tls.ssl, ret)
    if err == SSL_ERROR_WANT_READ or err == SSL_ERROR_WANT_WRITE:
      tls.reader = fut
      loop.waitReady(tls.tcpStream.fd, err, proc() =
        if tls.reader != fut: return
        tls.reader = nil
        loop.disarm(tls.tcpStream.fd)
        receive())
    elif ret == 0 or err == SSL_ERROR_ZERO_RETURN:
      fut.complete("")
    else:
      fut.fail(newException(system.IOError, "TLS read failed, SSL error: " & $err))

  loop.onReactor(receive)
  if not fut.finished:
    fut.addCallback(proc() =
      if fut.isCancelled:
        loop.onReactor(proc() =
          if tls.reader == fut:
            tls.reader = nil
            loop.unregister(tls.tcpStream.fd)))
  result = fut

proc sendAvailable(tls: TlsTransport, data: string, sent: var int): cint =
  while sent < data.len:
    ErrClearError()
    let ret = SSL_write(tls.ssl, cast[cstring](unsafeAddr data[sent]),
                        (data.len - sent).cint)
    if ret <= 0: return SSL_get_error(tls.ssl, ret)
    sent += ret

proc writeTls(s: AsyncStream, data: string): CpsVoidFuture =
  let tls = TlsTransport(s)
  let loop = getEventLoop()
  var sent = 0

  # Keep a stable buffer across SSL_write retries, and avoid allocating a
  # pending future or selector handle for immediately completed writes.
  var firstError: cint
  if not loop.shouldProxyToReactor():
    if tls.tcpStream.closed: return failedVoidFuture(closedError())
    if tls.writer != nil or tls.connecting != nil:
      return failedVoidFuture(newException(AsyncIoError, "TLS write already in progress"))
    firstError = tls.sendAvailable(data, sent)
    if sent == data.len: return cachedCompletedVoidFuture()
    if firstError != SSL_ERROR_WANT_READ and firstError != SSL_ERROR_WANT_WRITE:
      return failedVoidFuture(newException(
        system.IOError, "TLS write failed, SSL error: " & $firstError))

  let fut = newCpsVoidFuture()
  fut.pinFutureRuntime()

  proc send() =
    if tls.closed or tls.tcpStream.closed:
      if not fut.finished: fut.fail(closedError())
      return
    if fut.finished: return
    if tls.writer != nil or tls.connecting != nil:
      fut.fail(newException(AsyncIoError, "TLS write already in progress"))
      return
    # If the fast path blocked, arm it directly. Retry only after readiness.
    let err = if firstError != 0: firstError else: tls.sendAvailable(data, sent)
    firstError = 0
    if sent == data.len:
      fut.complete()
    elif err == SSL_ERROR_WANT_READ or err == SSL_ERROR_WANT_WRITE:
      var fd: SocketHandle
      try:
        fd = tls.writeHandle()
      except AsyncIoError as e:
        tls.close()
        fut.fail(e)
        return
      tls.writer = fut
      loop.waitReady(fd, err, proc() =
        if tls.writer != fut: return
        loop.disarm(fd)
        if fut.isCancelled:
          tls.close()
        else:
          tls.writer = nil
          send())
    else:
      fut.fail(newException(system.IOError, "TLS write failed, SSL error: " & $err))

  loop.onReactor(send)
  if not fut.finished:
    fut.addCallback(proc() =
      if fut.isCancelled:
        loop.onReactor(proc() =
          if tls.writer == fut: tls.close()))
  result = fut

proc initTransport*(tls: TlsTransport, tcp: TcpStream, ssl: SslPtr,
                    ownedCtx: SslCtx = nil) =
  ## Attach one SSL session to its TCP socket and initialize stream methods.
  tls.ssl = ssl
  tls.ownedCtx = ownedCtx
  tls.tcpStream = tcp
  when defined(posix) and not declared(writeWaitHandle):
    tls.writeFd = osInvalidSocket
  tls.readProc = readTls
  tls.writeProc = writeTls
  tls.closeProc = closeTls

proc getAlpnProtocol(tls: TlsTransport): string =
  var proto: cstring
  var protoLen: cuint
  SSL_get0_alpn_selected(tls.ssl, addr proto, addr protoLen)
  if protoLen > 0 and not proto.isNil:
    result = newString(protoLen)
    copyMem(addr result[0], proto, protoLen)
  else:
    result = "http/1.1"

proc handshake*[T: TlsTransport, F](tls: T, fut: F, verifyPeer = false) =
  ## Clients expose the stream before connecting. Servers return the stream
  ## through the accept future only after the handshake succeeds.
  let loop = getEventLoop()
  fut.pinFutureRuntime()

  proc negotiate() =
    if tls.closed or tls.tcpStream.closed:
      tls.close()
      if not fut.finished: fut.fail(closedError())
      return
    if fut.finished:
      tls.close()
      return
    when F is CpsVoidFuture:
      if tls.connecting != nil:
        fut.fail(newException(AsyncIoError, "TLS handshake already in progress"))
        return
      if tls.connected:
        fut.complete()
        return
      tls.connecting = fut
    ErrClearError()
    when F is CpsVoidFuture:
      let ret = SSL_connect(tls.ssl)
    else:
      let ret = SSL_accept(tls.ssl)
    if ret == 1:
      tls.connecting = nil
      tls.connected = true
      tls.alpnProto = tls.getAlpnProtocol()
      when F is CpsVoidFuture: fut.complete()
      else: fut.complete(tls)
      return
    let err = SSL_get_error(tls.ssl, ret)
    if err == SSL_ERROR_WANT_READ or err == SSL_ERROR_WANT_WRITE:
      loop.waitReady(tls.tcpStream.fd, err, proc() =
        if tls.closed: return
        loop.disarm(tls.tcpStream.fd)
        tls.connecting = nil
        negotiate())
    else:
      tls.connecting = nil
      # Read the verification result before close frees the SSL object.
      # An absent certificate or an interrupted handshake can also return
      # X509_V_OK, so this check only classifies an existing failure.
      let verification = if verifyPeer: SSL_get_verify_result(tls.ssl) else: X509_V_OK
      tls.close()
      if verification != X509_V_OK:
        let failure = newException(TlsCertificateError,
          "TLS certificate verification failed (X.509 code " & $verification & ")")
        failure.verifyCode = verification
        fut.fail(failure)
      else:
        fut.fail(newException(system.IOError, "TLS handshake failed, SSL error: " & $err))

  loop.onReactor(negotiate)
  if not fut.finished:
    fut.addCallback(proc() =
      if fut.isCancelled:
        loop.onReactor(proc() = tls.close()))
