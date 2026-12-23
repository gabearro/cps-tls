## Loopback scheduling checks for the TLS stream vtable.
import std/[nativesockets, os, osproc, strutils, tempfiles]
from std/posix import SO_SNDBUF
import cps/[runtime, eventloop]
import cps/io/[tcp, streams, buffered, timeouts]
import cps/tls/[client, server]

const DeadlineMs = 5_000

proc wait(fut: CpsVoidFuture) =
  let bounded = withTimeout(fut, DeadlineMs)
  runCps(bounded)
  bounded.read()

proc tcpPair(): (TcpStream, TcpStream) =
  let listener = tcpListen("127.0.0.1", 0)
  defer: listener.close()
  let accepting = listener.accept()
  let port = getSockName(listener.fd).int
  let client = runCps(withTimeout(tcpConnectIp("127.0.0.1", port), DeadlineMs))
  let peer = runCps(withTimeout(accepting, DeadlineMs))
  # Force backpressure even when the OS tunes loopback buffers aggressively.
  setSockOptInt(client.fd, SOL_SOCKET, SO_SNDBUF, 16 * 1024)
  setSockOptInt(peer.fd, SOL_SOCKET, SO_SNDBUF, 16 * 1024)
  (client, peer)

proc tlsPair(ctx: TlsServerContext): (TlsStream, TlsServerStream) =
  let (client, peer) = tcpPair()
  let tls = newTlsStream(client, "localhost", @["http/1.1"])
  let connecting = tls.tlsConnect()
  let accepting = ctx.tlsAccept(peer)
  wait(connecting)
  let server = runCps(withTimeout(accepting, DeadlineMs))
  doAssert tls.alpnProto == "http/1.1" and server.alpnProto == tls.alpnProto
  (tls, server)

proc duplex(sender, peer: AsyncStream) =
  let pending = sender.read(4)
  let payload = repeat("z", 2 * 1024 * 1024)
  let writing = sender.write(payload)
  doAssert not pending.finished and not writing.finished
  let overlapping = sender.write("extra")
  doAssert overlapping.finished and overlapping.hasError
  wait(peer.write("ping"))
  doAssert runCps(withTimeout(pending, DeadlineMs)) == "ping"
  let drain = newBufferedReader(peer).readExact(payload.len)
  doAssert runCps(withTimeout(drain, DeadlineMs)) == payload
  wait(writing)
  let reading = sender.read(4)
  let blocked = sender.write(payload)
  doAssert not reading.finished and not blocked.finished
  sender.close()
  doAssert reading.finished and reading.getError of ConnectionClosedError
  doAssert blocked.finished and blocked.getError of ConnectionClosedError
  peer.close()

proc main() =
  let dir = createTempDir("cps-tls-", "")
  defer: removeDir(dir)
  let cert = dir / "cert.pem"
  let key = dir / "key.pem"
  doAssert execCmd("openssl req -x509 -newkey rsa:2048 -nodes -days 1" &
    " -subj /CN=localhost -out " & quoteShell(cert) & " -keyout " &
    quoteShell(key) & " 2>/dev/null") == 0
  putEnv("SSL_CERT_FILE", cert)
  let ctx = newTlsServerContext(cert, key, @["http/1.1"])
  defer: ctx.closeTlsServerContext()

  block wrongIdentity:
    let (client, peer) = tcpPair()
    let tls = newTlsStream(client, "wrong.invalid", verifyPeer = true)
    let connecting = withTimeout(tls.tlsConnect(), DeadlineMs)
    let accepting = ctx.tlsAccept(peer)
    runCps(connecting)
    doAssert connecting.getError of TlsCertificateError
    doAssert (ref TlsCertificateError)(connecting.getError).verifyCode != 0
    doAssert "wrong.invalid" notin connecting.getError.msg
    doAssert tls.closed and client.closed
    if not accepting.finished: accepting.cancel()
    peer.close()

  block earlyDisconnect:
    let (client, peer) = tcpPair()
    let tls = newTlsStream(client, "localhost", verifyPeer = true)
    let connecting = withTimeout(tls.tlsConnect(), DeadlineMs)
    peer.close()
    runCps(connecting)
    doAssert connecting.getError of system.IOError
    doAssert not (connecting.getError of TlsCertificateError)
    doAssert tls.closed and client.closed
  echo "PASS: certificate rejection is distinct from an interrupted handshake"

  block closeDuringHandshake:
    let (client, peer) = tcpPair()
    let tls = newTlsStream(client, "localhost")
    let pending = tls.tlsConnect()
    doAssert not pending.finished
    tls.close()
    doAssert pending.finished and pending.getError of ConnectionClosedError
    peer.close()

  block cancelHandshake:
    let (client, peer) = tcpPair()
    let tls = newTlsStream(client, "localhost")
    let connecting = tls.tlsConnect()
    let bounded = withTimeout(connecting, 10)
    runCps(bounded)
    doAssert bounded.getError of streams.TimeoutError
    doAssert connecting.isCancelled and tls.closed and client.closed
    peer.close()

  block cancelAccept:
    let (client, peer) = tcpPair()
    let accepting = ctx.tlsAccept(peer)
    doAssert not accepting.finished
    accepting.cancel()
    doAssert peer.closed
    client.close()
  echo "PASS: TLS handshake cancellation and close"

  block cancelledRead:
    let (client, peer) = tlsPair(ctx)
    let pending = client.read(1)
    pending.cancel()
    wait(peer.write("a"))
    # Deliver the readiness event before registering a replacement read.
    runCps(cpsSleep(15))
    doAssert runCps(withTimeout(client.read(1), DeadlineMs)) == "a"
    let waiting = client.read(1)
    let overlapping = client.read(1)
    doAssert overlapping.finished and overlapping.hasError
    wait(peer.write("b"))
    doAssert runCps(withTimeout(waiting, DeadlineMs)) == "b"
    client.close()
    peer.close()
  echo "PASS: cancelled TLS reads leave subsequent bytes untouched"

  block clientDuplex:
    let (client, peer) = tlsPair(ctx)
    duplex(client, peer)
  block serverDuplex:
    let (client, peer) = tlsPair(ctx)
    duplex(peer, client)
  echo "PASS: concurrent TLS reader and blocked writer in both directions"

  block cancelledWrite:
    let (client, peer) = tlsPair(ctx)
    let pending = client.read(1)
    let writing = client.write(repeat("z", 2 * 1024 * 1024))
    doAssert not writing.finished
    writing.cancel()
    doAssert client.closed and client.tcpStream.closed
    doAssert pending.finished and pending.getError of ConnectionClosedError
    peer.close()
  runCps(cpsSleep(5))
  doAssert not getEventLoop().hasWork
  echo "PASS: cancelled TLS write releases pending I/O and closes cleanly"

main()
