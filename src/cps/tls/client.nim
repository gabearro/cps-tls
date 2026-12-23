## TLS Layer for CPS Async Streams
##
## Wraps OpenSSL to provide TLS encryption over TcpStream via AsyncStream vtable.
## Supports ALPN negotiation for HTTP/2.

import std/[nativesockets, net, strutils, openssl]
import cps/runtime
import cps/io/tcp
import ./private/transport
import ./fingerprint
export transport.TlsCertificateError

when defined(useBoringSSL):
  import ./boringssl
  import ./boringssl_compat

# SSL_CTX_set_min/max_proto_version are macros in OpenSSL 3.x,
# implemented via SSL_CTX_ctrl. We call ctrl directly for OpenSSL.
# In BoringSSL these are real functions (imported via boringssl.nim).
const TLS1_2_VERSION* = 0x0303.clong

## Expose the native `SSL_CTX_ctrl` binding used by the TLS transport.
proc SSL_CTX_ctrl*(ctx: SslCtx, cmd: clong, larg: clong, parg: pointer): clong
  {.cdecl, dynlib: DLLSSLName, importc.}

## Expose the native `SSL_CTX_set_default_verify_paths` binding used by the TLS transport.
proc SSL_CTX_set_default_verify_paths*(ctx: SslCtx): cint
  {.cdecl, dynlib: DLLSSLName, importc.}

proc sslCtxSetMinProtoVersion(ctx: SslCtx, version: clong): bool =
  when defined(useBoringSSL):
    boringssl.SSL_CTX_set_min_proto_version(ctx, uint16(version)) != 0
  else:
    const SSL_CTRL_SET_MIN_PROTO_VERSION = 123.clong
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, version, nil) != 0

when not defined(useBoringSSL):
  const SSL_CTRL_SET_MAX_PROTO_VERSION = 124.clong
  proc sslCtxSetMaxProtoVersion(ctx: SslCtx, version: clong): bool =
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MAX_PROTO_VERSION, version, nil) != 0
else:
  proc sslCtxSetMaxProtoVersion(ctx: SslCtx, version: clong): bool =
    boringssl.SSL_CTX_set_max_proto_version(ctx, uint16(version)) != 0

# SSL_CTX_set_ciphersuites for TLS 1.3 (OpenSSL 1.1.1+ / BoringSSL)
## Expose the native `SSL_CTX_set_ciphersuites` binding used by the TLS transport.
proc SSL_CTX_set_ciphersuites*(ctx: SslCtx, str: cstring): cint
  {.cdecl, dynlib: DLLSSLName, importc.}

# SSL_CTX_set1_groups_list / SSL_CTX_set1_sigalgs_list
# In OpenSSL 3.x these are macros via SSL_CTX_ctrl.
# In BoringSSL they are real functions (imported via boringssl.nim).
when not defined(useBoringSSL):
  const SSL_CTRL_SET_GROUPS_LIST = 92.clong
  const SSL_CTRL_SET_SIGALGS_LIST = 98.clong
  proc SSL_CTX_set1_groups_list*(ctx: SslCtx, list: cstring): clong =
    ## Expose the native `SSL_CTX_set1_groups_list` binding used by the TLS transport.
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_GROUPS_LIST, 0, cast[pointer](list))
  proc SSL_CTX_set1_sigalgs_list*(ctx: SslCtx, str: cstring): clong =
    ## Expose the native `SSL_CTX_set1_sigalgs_list` binding used by the TLS transport.
    SSL_CTX_ctrl(ctx, SSL_CTRL_SET_SIGALGS_LIST, 0, cast[pointer](str))

type
  TlsStream* = ref object of TlsTransport
    verifyPeer: bool

proc tlsShutdownWrite*(tls: TlsStream) =
  ## Send TLS close_notify without closing the stream or freeing SSL state.
  ## Used for graceful IRC disconnect: sends close_notify so the server
  ## knows the TLS session is ending cleanly, but keeps the read side
  ## open so readLoop can still see the server's response.
  tls.shutdownWrite()

# ============================================================
# Constructor
# ============================================================

proc SSL_get0_param(ssl: SslPtr): pointer {.cdecl, dynlib: DLLSSLName, importc.}
proc X509_VERIFY_PARAM_set1_ip_asc(param: pointer, ip: cstring): cint
  {.cdecl, dynlib: DLLUtilName, importc.}
proc X509_VERIFY_PARAM_set1_host(param: pointer, host: cstring, length: csize_t): cint
  {.cdecl, dynlib: DLLUtilName, importc.}

proc newTlsStream*(tcpStream: TcpStream, hostname: string,
                   alpnProtocols: openArray[string] = @["h2", "http/1.1"],
                   fp: TlsFingerprint = nil, verifyPeer = false): TlsStream =
  ## Create a TLS stream wrapping a TCP stream.
  ## Supports ALPN negotiation for HTTP/2.
  ## When `fp` is provided, applies the TLS fingerprint profile to the
  ## SSL context for browser impersonation.
  ## Set verifyPeer to require both a trusted certificate chain and an
  ## identity matching the destination hostname or literal IP address.
  if verifyPeer and (hostname.len == 0 or '\0' in hostname or hostname[0] == '.'):
    raise newException(system.IOError, "TLS peer verification needs a hostname or IP address")

  # Initialize OpenSSL
  SSL_library_init()
  SSL_load_error_strings()

  let ctx = SSL_CTX_new(TLS_method())
  if ctx.isNil:
    raise newException(system.IOError, "Failed to create SSL context")

  if fp != nil:
    # Apply fingerprint profile

    # Version control
    discard sslCtxSetMinProtoVersion(ctx, fp.minVersion.clong)
    discard sslCtxSetMaxProtoVersion(ctx, fp.maxVersion.clong)

    # Cipher suites (TLS 1.2) — works in both OpenSSL and BoringSSL
    if fp.cipherList.len > 0:
      discard SSL_CTX_set_cipher_list(ctx, fp.cipherList.cstring)

    # TLS 1.3 cipher suites — OpenSSL 1.1.1+ and BoringSSL
    if fp.cipherSuites.len > 0:
      discard SSL_CTX_set_ciphersuites(ctx, fp.cipherSuites.cstring)

    # Supported groups
    if fp.supportedGroups.len > 0:
      let rc = SSL_CTX_set1_groups_list(ctx, fp.supportedGroups.cstring)
      if rc == 0:
        # Post-quantum group may not be supported; fallback without it
        let fallback = fp.supportedGroups.replace("X25519Kyber768Draft00:", "")
        discard SSL_CTX_set1_groups_list(ctx, fallback.cstring)

    # Signature algorithms
    if fp.signatureAlgorithms.len > 0:
      discard SSL_CTX_set1_sigalgs_list(ctx, fp.signatureAlgorithms.cstring)

    # BoringSSL-only features
    when defined(useBoringSSL):
      if fp.greaseEnabled:
        SSL_CTX_set_grease_enabled(ctx, 1)
      if fp.permuteExtensions:
        SSL_CTX_set_permute_extensions(ctx, 1)
      if fp.certCompression:
        # Register Brotli cert compression algorithm.
        # compress=nil (client doesn't compress), decompress=nil (best-effort:
        # the extension appears in ClientHello but if the server sends compressed
        # certs we can't decompress — server will fall back to uncompressed).
        discard SSL_CTX_add_cert_compression_alg(ctx, CertCompressionBrotli, nil, nil)

    # ALPN: explicit parameter takes precedence over fingerprint's list
    let alpnToUse = if alpnProtocols.len > 0: @(alpnProtocols)
                    elif fp.alpnProtocols.len > 0: fp.alpnProtocols
                    else: @[]
    if alpnToUse.len > 0:
      var alpnBuf: seq[byte]
      for proto in alpnToUse:
        alpnBuf.add byte(proto.len)
        for c in proto:
          alpnBuf.add byte(c)
      discard SSL_CTX_set_alpn_protos(ctx, cast[cstring](addr alpnBuf[0]), cuint(alpnBuf.len))
  else:
    # Default behavior: TLS 1.2 minimum + ALPN
    discard sslCtxSetMinProtoVersion(ctx, TLS1_2_VERSION)
    if alpnProtocols.len > 0:
      var alpnBuf: seq[byte]
      for proto in alpnProtocols:
        alpnBuf.add byte(proto.len)
        for c in proto:
          alpnBuf.add byte(c)
      discard SSL_CTX_set_alpn_protos(ctx, cast[cstring](addr alpnBuf[0]), cuint(alpnBuf.len))

  # Load system CA certificates for peer verification
  if SSL_CTX_set_default_verify_paths(ctx) != 1:
    # Fallback: try common CA bundle paths
    const caPaths = [
      "/etc/ssl/certs",                          # Linux
      "/opt/homebrew/etc/openssl@3/cert.pem",    # macOS Homebrew ARM
      "/usr/local/etc/openssl@3/cert.pem",       # macOS Homebrew x86
    ]
    const caFiles = [
      "/etc/ssl/cert.pem",                       # macOS system
      "/etc/pki/tls/certs/ca-bundle.crt",        # RHEL/Fedora
    ]
    var loaded = false
    for f in caFiles:
      if SSL_CTX_load_verify_locations(ctx, f.cstring, nil) == 1:
        loaded = true
        break
    if not loaded:
      for d in caPaths:
        if SSL_CTX_load_verify_locations(ctx, nil, d.cstring) == 1:
          loaded = true
          break
    # If no CA certs found, verification will fail for HTTPS — that's correct
    # behavior rather than silently accepting any certificate.

  if verifyPeer:
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nil)
    # A default trust directory can exist but contain no CA certificates
    # on a Mac without the developer's package manager.
    when defined(macosx):
      discard SSL_CTX_load_verify_locations(ctx, "/etc/ssl/cert.pem".cstring, nil)

  let ssl = SSL_new(ctx)
  if ssl.isNil:
    SSL_CTX_free(ctx)
    raise newException(system.IOError, "Failed to create SSL object")

  let literal = verifyPeer and isIpAddress(hostname)
  if verifyPeer:
    let param = SSL_get0_param(ssl)
    let ok = if param == nil: 0.cint
             elif literal: X509_VERIFY_PARAM_set1_ip_asc(param, hostname.cstring)
             else: X509_VERIFY_PARAM_set1_host(param, hostname.cstring, hostname.len.csize_t)
    if ok != 1:
      SSL_free(ssl)
      SSL_CTX_free(ctx)
      raise newException(system.IOError, "Unable to configure TLS peer verification")
  if not literal: discard SSL_set_tlsext_host_name(ssl, hostname.cstring)

  # BoringSSL ALPS: set on SSL object after SSL_new
  when defined(useBoringSSL):
    if fp != nil and fp.alpsEnabled:
      # Register empty ALPS settings for "h2" (Chrome sends empty ALPS)
      let h2Proto = "h2"
      discard SSL_add_application_settings(ssl,
        cast[ptr uint8](unsafeAddr h2Proto[0]), csize_t(h2Proto.len),
        nil, 0)

  # Attach the socket fd
  discard SSL_set_fd(ssl, tcpStream.fd)

  result = TlsStream(verifyPeer: verifyPeer)
  result.initTransport(tcpStream, ssl, ctx)

proc tlsConnect*(tls: TlsStream): CpsVoidFuture =
  ## Perform TLS handshake asynchronously. With peer verification enabled,
  ## certificate rejection raises TlsCertificateError, a subtype of IOError.
  result = newCpsVoidFuture()
  tls.handshake(result, tls.verifyPeer)
