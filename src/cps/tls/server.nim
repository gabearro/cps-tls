## Server-Side TLS
##
## Provides TLS server context creation (certificate/key loading, ALPN),
## async SSL_accept handshake, and AsyncStream vtable for server connections.
##
## IMPORTANT: All SSL operations (SSL_accept, SSL_read, SSL_write) must run
## on the reactor thread. In MT mode, if called from a worker thread, the
## initial call is proxied to the event loop via postToEventLoop.

import std/[nativesockets, net, openssl]
import cps/runtime
import cps/io/tcp
import ./private/transport

# Reuse the SSL_CTX_ctrl binding from client tls.nim for min proto version
const SSL_CTRL_SET_MIN_PROTO_VERSION = 123.clong
const TLS1_2_VERSION = 0x0303.clong
const SSL_FILETYPE_PEM = 1.cint

## Expose the native `SSL_CTX_ctrl` binding used by the TLS transport.
proc SSL_CTX_ctrl*(ctx: SslCtx, cmd: clong, larg: clong, parg: pointer): clong
  {.cdecl, dynlib: DLLSSLName, importc.}

type
  TlsServerContext* = ref object
    sslCtx*: SslCtx
    alpnProtocols*: seq[string]
    alpnWire*: seq[byte]  ## Wire-format of server preferred protocols
    alpnRooted: bool

  TlsServerStream* = ref object of TlsTransport
    ctx: TlsServerContext

# ============================================================
# ALPN server callback
# ============================================================

proc alpnSelectCallback(ssl: SslPtr, outProto: ptr cstring,
                         outLen: cstring,  # Actually ptr cuchar
                         inProto: cstring, inLen: cuint,
                         arg: pointer): cint {.cdecl.} =
  let serverCtx = cast[TlsServerContext](arg)
  if serverCtx.alpnWire.len == 0:
    return 3  # SSL_TLSEXT_ERR_NOACK

  let ret = SSL_select_next_proto(
    outProto,
    outLen,
    cast[cstring](unsafeAddr serverCtx.alpnWire[0]),
    cuint(serverCtx.alpnWire.len),
    inProto,
    inLen
  )
  if ret == 1:  # OPENSSL_NPN_NEGOTIATED
    return 0    # SSL_TLSEXT_ERR_OK
  else:
    return 3    # SSL_TLSEXT_ERR_NOACK

# ============================================================
# TLS Server Context
# ============================================================

proc newTlsServerContext*(certFile: string, keyFile: string,
                           alpnProtocols: seq[string] = @["h2", "http/1.1"]): TlsServerContext =
  ## Create a new TLS server context.
  SSL_library_init()
  SSL_load_error_strings()

  let ctx = SSL_CTX_new(TLS_method())
  if ctx.isNil:
    raise newException(system.IOError, "Failed to create server SSL context")

  discard SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil)

  if SSL_CTX_use_certificate_chain_file(ctx, certFile.cstring) != 1:
    SSL_CTX_free(ctx)
    raise newException(system.IOError, "Failed to load certificate: " & certFile)

  if SSL_CTX_use_PrivateKey_file(ctx, keyFile.cstring, SSL_FILETYPE_PEM) != 1:
    SSL_CTX_free(ctx)
    raise newException(system.IOError, "Failed to load private key: " & keyFile)

  if SSL_CTX_check_private_key(ctx) != 1:
    SSL_CTX_free(ctx)
    raise newException(system.IOError, "Private key does not match certificate")

  result = TlsServerContext(
    sslCtx: ctx,
    alpnProtocols: alpnProtocols
  )

  for proto in alpnProtocols:
    result.alpnWire.add byte(proto.len)
    for c in proto:
      result.alpnWire.add byte(c)

  if alpnProtocols.len > 0:
    GC_ref(result)
    result.alpnRooted = true
    discard SSL_CTX_set_alpn_select_cb(ctx, alpnSelectCallback,
                                        cast[pointer](result))

proc closeTlsServerContext*(ctx: TlsServerContext) =
  ## Close TLS server context and release its owned resources.
  if not ctx.sslCtx.isNil:
    SSL_CTX_free(ctx.sslCtx)
    ctx.sslCtx = nil
  if ctx.alpnRooted:
    ctx.alpnRooted = false
    GC_unref(ctx)

proc tlsAccept*(ctx: TlsServerContext, tcpStream: TcpStream): CpsFuture[TlsServerStream] =
  ## Perform TLS server handshake asynchronously.
  let fut = newCpsFuture[TlsServerStream]()

  let ssl = SSL_new(ctx.sslCtx)
  if ssl.isNil:
    fut.fail(newException(system.IOError, "Failed to create server SSL object"))
    return fut

  discard SSL_set_fd(ssl, tcpStream.fd)

  let tls = TlsServerStream(ctx: ctx)
  tls.initTransport(tcpStream, ssl)
  tls.handshake(fut)
  result = fut
