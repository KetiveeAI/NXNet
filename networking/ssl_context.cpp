// Copyright (c) 2025 KetiveeAI. All rights reserved.
// Licensed under KPL-2.0. See LICENSE file for details.
/**
 * @file ssl_context.cpp
 * @brief SSL/TLS context implementation using OpenSSL
 */

#include "ssl_context.hpp"

#ifdef _WIN32
// Before OpenSSL: its headers #undef the wincrypt.h macros (X509_NAME, ...)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <wincrypt.h>
#endif

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>

#include <cstring>
#include <sstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <unordered_map>

namespace Zepra::Networking {

// =============================================================================
// TLS session cache (resumption skips the certificate exchange on reconnects)
// =============================================================================

// Only sessions from handshakes whose certificate verified are stored, and only
// sockets that verify certificates resume them, so resumption never stands in
// for a verification that didn't happen.
struct SessionCacheAccess {
    static constexpr size_t MAX_SESSIONS = 256;

    std::mutex mutex;
    std::unordered_map<std::string, SSL_SESSION*> sessions;

    // Never destroyed: OpenSSL may already be cleaned up when statics are torn down
    static SessionCacheAccess& instance() {
        static SessionCacheAccess* cache = new SessionCacheAccess();
        return *cache;
    }

    // Returns a new reference the caller must free, or nullptr
    SSL_SESSION* find(const std::string& key) {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = sessions.find(key);
        if (it == sessions.end()) return nullptr;
        if (!SSL_SESSION_is_resumable(it->second)) {
            SSL_SESSION_free(it->second);
            sessions.erase(it);
            return nullptr;
        }
        SSL_SESSION_up_ref(it->second);
        return it->second;
    }

    // Takes ownership of session
    void store(const std::string& key, SSL_SESSION* session) {
        std::lock_guard<std::mutex> lock(mutex);
        auto it = sessions.find(key);
        if (it != sessions.end()) {
            SSL_SESSION_free(it->second);
            it->second = session;
            return;
        }
        if (sessions.size() >= MAX_SESSIONS) {
            for (auto& entry : sessions) SSL_SESSION_free(entry.second);
            sessions.clear();
        }
        sessions.emplace(key, session);
    }

    // SSL_CTX new-session callback; also receives TLS 1.3 tickets sent after the handshake
    static int onNewSession(SSL* ssl, SSL_SESSION* session) {
        auto* socket = static_cast<SSLContext::SSLSocket*>(SSL_get_app_data(ssl));
        if (!socket || !socket->verifyCertificate_ || socket->sessionKey_.empty()) return 0;
        if (SSL_get_verify_result(ssl) != X509_V_OK) return 0;
        instance().store(socket->sessionKey_, session);
        return 1;  // we keep the reference
    }
};

#ifdef _WIN32
// Copies the certificates of a Windows system store ("ROOT", "CA") into
// OpenSSL's trust store; returns how many were added.
static int importWindowsCertStore(X509_STORE* store, const wchar_t* storeName) {
    HCERTSTORE winStore = CertOpenSystemStoreW(0, storeName);
    if (!winStore) return 0;
    int added = 0;
    PCCERT_CONTEXT cert = nullptr;
    while ((cert = CertEnumCertificatesInStore(winStore, cert)) != nullptr) {
        const unsigned char* der = cert->pbCertEncoded;
        X509* x509 = d2i_X509(nullptr, &der, static_cast<long>(cert->cbCertEncoded));
        if (x509) {
            if (X509_STORE_add_cert(store, x509) == 1) added++;
            X509_free(x509);
        }
    }
    CertCloseStore(winStore, 0);
    ERR_clear_error();  // duplicates are reported as errors; not a failure
    return added;
}
#endif

// =============================================================================
// SSLContext Implementation
// =============================================================================

SSLContext::SSLContext() {}

SSLContext::~SSLContext() {
    shutdown();
}

bool SSLContext::initialize() {
    // Initialize OpenSSL (thread-safe on modern OpenSSL)
    OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, nullptr);
    
    // Create context with TLS 1.2+ only
    const SSL_METHOD* method = TLS_client_method();
    ctx_ = SSL_CTX_new(method);
    
    if (!ctx_) {
        return false;
    }
    
    SSL_CTX* sslCtx = static_cast<SSL_CTX*>(ctx_);
    
    // ===== Security Options =====
    // Disable older insecure protocols
    SSL_CTX_set_options(sslCtx, 
        SSL_OP_NO_SSLv2 | 
        SSL_OP_NO_SSLv3 | 
        SSL_OP_NO_TLSv1 |
        SSL_OP_NO_TLSv1_1 |
        SSL_OP_NO_COMPRESSION |           // Disable CRIME attack vector
        SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION |
        SSL_OP_CIPHER_SERVER_PREFERENCE   // Let server choose cipher
    );
    
    // Set TLS version range
    SSL_CTX_set_min_proto_version(sslCtx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(sslCtx, TLS1_3_VERSION);
    
    // ===== Modern Cipher Suites =====
    // TLS 1.3 ciphers (automatic in OpenSSL 1.1.1+)
    SSL_CTX_set_ciphersuites(sslCtx, 
        "TLS_AES_256_GCM_SHA384:"
        "TLS_CHACHA20_POLY1305_SHA256:"
        "TLS_AES_128_GCM_SHA256");
    
    // TLS 1.2 ciphers (AEAD only, no CBC)
    SSL_CTX_set_cipher_list(sslCtx,
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305:"
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256");
    
    // ===== Session Caching =====
    SSL_CTX_set_session_cache_mode(sslCtx, 
        SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_cache_size(sslCtx, 1024);
    SSL_CTX_sess_set_new_cb(sslCtx, &SessionCacheAccess::onNewSession);
    
    // ===== Certificate Verification =====
    SSL_CTX_set_verify(sslCtx, SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_verify_depth(sslCtx, 10);
    
    // ===== ALPN (HTTP/1.1 only for now) =====
    // Note: We don't support HTTP/2 framing yet, so only advertise HTTP/1.1
    static const unsigned char alpn[] = {
        8, 'h', 't', 't', 'p', '/', '1', '.', '1'  // HTTP/1.1
    };
    SSL_CTX_set_alpn_protos(sslCtx, alpn, sizeof(alpn));
    
    // ===== OCSP Stapling =====
    SSL_CTX_set_tlsext_status_type(sslCtx, TLSEXT_STATUSTYPE_ocsp);
    
    // Load system certificates
    loadSystemCertificates();
    
    return true;
}

void SSLContext::shutdown() {
    if (ctx_) {
        SSL_CTX_free(static_cast<SSL_CTX*>(ctx_));
        ctx_ = nullptr;
    }
}

void SSLContext::setMinVersion(TLSVersion version) {
    minVersion_ = version;
    if (ctx_) {
        int v = TLS1_2_VERSION;
        switch (version) {
            case TLSVersion::TLS_1_0: v = TLS1_VERSION; break;
            case TLSVersion::TLS_1_1: v = TLS1_1_VERSION; break;
            case TLSVersion::TLS_1_2: v = TLS1_2_VERSION; break;
            case TLSVersion::TLS_1_3: v = TLS1_3_VERSION; break;
        }
        SSL_CTX_set_min_proto_version(static_cast<SSL_CTX*>(ctx_), v);
    }
}

void SSLContext::setMaxVersion(TLSVersion version) {
    maxVersion_ = version;
    if (ctx_) {
        int v = TLS1_3_VERSION;
        switch (version) {
            case TLSVersion::TLS_1_0: v = TLS1_VERSION; break;
            case TLSVersion::TLS_1_1: v = TLS1_1_VERSION; break;
            case TLSVersion::TLS_1_2: v = TLS1_2_VERSION; break;
            case TLSVersion::TLS_1_3: v = TLS1_3_VERSION; break;
        }
        SSL_CTX_set_max_proto_version(static_cast<SSL_CTX*>(ctx_), v);
    }
}

bool SSLContext::loadSystemCertificates() {
    if (!ctx_) return false;
    
    SSL_CTX* sslCtx = static_cast<SSL_CTX*>(ctx_);

#ifdef _WIN32
    // Windows keeps trusted roots in the system certificate stores
    X509_STORE* store = SSL_CTX_get_cert_store(sslCtx);
    if (importWindowsCertStore(store, L"ROOT") + importWindowsCertStore(store, L"CA") > 0) {
        return true;
    }
#endif
    
    // Try common system certificate locations
    const char* paths[] = {
        "/etc/ssl/certs/ca-certificates.crt",  // Debian/Ubuntu
        "/etc/pki/tls/certs/ca-bundle.crt",    // RHEL/CentOS
        "/etc/ssl/ca-bundle.pem",               // OpenSUSE
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        nullptr
    };
    
    for (int i = 0; paths[i]; ++i) {
        if (SSL_CTX_load_verify_locations(sslCtx, paths[i], nullptr) == 1) {
            return true;
        }
    }
    
    // Try default paths
    return SSL_CTX_set_default_verify_paths(sslCtx) == 1;
}

bool SSLContext::loadCertificateFile(const std::string& path) {
    if (!ctx_) return false;
    
    SSL_CTX* sslCtx = static_cast<SSL_CTX*>(ctx_);
    return SSL_CTX_load_verify_locations(sslCtx, path.c_str(), nullptr) == 1;
}

bool SSLContext::loadCertificateData(const std::vector<uint8_t>& data) {
    if (!ctx_ || data.empty()) return false;
    
    BIO* bio = BIO_new_mem_buf(data.data(), static_cast<int>(data.size()));
    if (!bio) return false;
    
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    
    if (!cert) return false;
    
    X509_STORE* store = SSL_CTX_get_cert_store(static_cast<SSL_CTX*>(ctx_));
    int result = X509_STORE_add_cert(store, cert);
    X509_free(cert);
    
    return result == 1;
}

void SSLContext::setCipherSuites(const std::string& ciphers) {
    if (!ctx_) return;
    SSL_CTX_set_cipher_list(static_cast<SSL_CTX*>(ctx_), ciphers.c_str());
}

void SSLContext::setVerifyHostname(bool verify) {
    verifyHostname_ = verify;
}

void SSLContext::setVerifyCertificate(bool verify) {
    verifyCertificate_ = verify;
    if (ctx_) {
        SSL_CTX* sslCtx = static_cast<SSL_CTX*>(ctx_);
        SSL_CTX_set_verify(sslCtx, 
            verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);
    }
}

void SSLContext::setVerifyCallback(VerifyCallback callback) {
    verifyCallback_ = std::move(callback);
}

CertVerifyResult SSLContext::verifyCertificate(const std::string& hostname,
                                                const std::vector<uint8_t>& certData) {
    if (certData.empty()) {
        return CertVerifyResult::UNKNOWN_ERROR;
    }
    
    BIO* bio = BIO_new_mem_buf(certData.data(), static_cast<int>(certData.size()));
    if (!bio) return CertVerifyResult::UNKNOWN_ERROR;
    
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    
    if (!cert) return CertVerifyResult::UNKNOWN_ERROR;
    
    // Check expiration
    if (X509_cmp_current_time(X509_get_notBefore(cert)) > 0) {
        X509_free(cert);
        return CertVerifyResult::NOT_YET_VALID;
    }
    
    if (X509_cmp_current_time(X509_get_notAfter(cert)) < 0) {
        X509_free(cert);
        return CertVerifyResult::EXPIRED;
    }
    
    // Check hostname
    if (verifyHostname_ && !hostname.empty()) {
        if (X509_check_host(cert, hostname.c_str(), hostname.length(), 0, nullptr) != 1) {
            X509_free(cert);
            return CertVerifyResult::HOSTNAME_MISMATCH;
        }
    }
    
    // Check if self-signed
    if (X509_check_issued(cert, cert) == X509_V_OK) {
        X509_free(cert);
        return CertVerifyResult::SELF_SIGNED;
    }
    
    X509_free(cert);
    return CertVerifyResult::OK;
}

CertificateInfo SSLContext::getCertificateInfo(const std::vector<uint8_t>& certData) {
    CertificateInfo info;
    
    if (certData.empty()) return info;
    
    BIO* bio = BIO_new_mem_buf(certData.data(), static_cast<int>(certData.size()));
    if (!bio) return info;
    
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    
    if (!cert) return info;
    
    // Subject
    const X509_NAME* subject = X509_get_subject_name(cert);
    char subjectBuf[256] = {0};
    X509_NAME_oneline(subject, subjectBuf, sizeof(subjectBuf));
    info.subject = subjectBuf;
    
    // Issuer
    const X509_NAME* issuer = X509_get_issuer_name(cert);
    char issuerBuf[256] = {0};
    X509_NAME_oneline(issuer, issuerBuf, sizeof(issuerBuf));
    info.issuer = issuerBuf;
    
    // Serial number
    ASN1_INTEGER* serial = X509_get_serialNumber(cert);
    BIGNUM* bn = ASN1_INTEGER_to_BN(serial, nullptr);
    if (bn) {
        char* hex = BN_bn2hex(bn);
        if (hex) {
            info.serialNumber = hex;
            OPENSSL_free(hex);
        }
        BN_free(bn);
    }
    
    // Fingerprint (SHA256)
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdLen = 0;
    if (X509_digest(cert, EVP_sha256(), md, &mdLen)) {
        std::ostringstream oss;
        for (unsigned int i = 0; i < mdLen; ++i) {
            if (i > 0) oss << ":";
            oss << std::hex << std::uppercase << std::setfill('0') 
                << std::setw(2) << static_cast<int>(md[i]);
        }
        info.fingerprint = oss.str();
    }
    
    // Validity
    ASN1_TIME* notBefore = X509_get_notBefore(cert);
    ASN1_TIME* notAfter = X509_get_notAfter(cert);
    
    BIO* timeBio = BIO_new(BIO_s_mem());
    if (timeBio) {
        ASN1_TIME_print(timeBio, notBefore);
        char timeBuf[64] = {0};
        BIO_read(timeBio, timeBuf, sizeof(timeBuf) - 1);
        info.notBefore = timeBuf;
        
        BIO_reset(timeBio);
        ASN1_TIME_print(timeBio, notAfter);
        std::memset(timeBuf, 0, sizeof(timeBuf));
        BIO_read(timeBio, timeBuf, sizeof(timeBuf) - 1);
        info.notAfter = timeBuf;
        
        BIO_free(timeBio);
    }
    
    // Key bits
    EVP_PKEY* pkey = X509_get_pubkey(cert);
    if (pkey) {
        info.keyBits = EVP_PKEY_bits(pkey);
        EVP_PKEY_free(pkey);
    }
    
    // Is CA
    info.isCA = X509_check_ca(cert) > 0;
    
    X509_free(cert);
    return info;
}

std::unique_ptr<SSLContext::SSLSocket> SSLContext::createSocket(int fd) {
    return std::make_unique<SSLSocket>(this, fd);
}

std::unique_ptr<SSLContext::SSLSocket> SSLContext::createSocket(int fd, bool verifyCertificate) {
    return std::make_unique<SSLSocket>(this, fd, verifyCertificate);
}

std::string SSLContext::getLastError() {
    char buf[256];
    ERR_error_string_n(ERR_get_error(), buf, sizeof(buf));
    return buf;
}

// =============================================================================
// SSLSocket Implementation
// =============================================================================

SSLContext::SSLSocket::SSLSocket(SSLContext* ctx, int fd)
    : SSLSocket(ctx, fd, ctx->verifyCertificate_) {}

SSLContext::SSLSocket::SSLSocket(SSLContext* ctx, int fd, bool verifyCertificate)
    : ctx_(ctx), fd_(fd), verifyCertificate_(verifyCertificate) {

    if (ctx_->ctx_) {
        ssl_ = SSL_new(static_cast<SSL_CTX*>(ctx_->ctx_));
        if (ssl_) {
            SSL* ssl = static_cast<SSL*>(ssl_);
            SSL_set_fd(ssl, fd);
            SSL_set_verify(ssl, verifyCertificate_ ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, nullptr);
            SSL_set_app_data(ssl, this);
        }
    }
}

SSLContext::SSLSocket::~SSLSocket() {
    close();
}

CertVerifyResult mapVerifyResult(long result) {
    switch (result) {
        case X509_V_OK: return CertVerifyResult::OK;
        case X509_V_ERR_CERT_HAS_EXPIRED:
        case X509_V_ERR_CRL_HAS_EXPIRED: return CertVerifyResult::EXPIRED;
        case X509_V_ERR_CERT_NOT_YET_VALID:
        case X509_V_ERR_CRL_NOT_YET_VALID: return CertVerifyResult::NOT_YET_VALID;
        case X509_V_ERR_CERT_REVOKED: return CertVerifyResult::REVOKED;
        case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
        case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: return CertVerifyResult::SELF_SIGNED;
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
        case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
        case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: return CertVerifyResult::UNTRUSTED_ROOT;
#ifdef X509_V_ERR_HOSTNAME_MISMATCH
        case X509_V_ERR_HOSTNAME_MISMATCH: return CertVerifyResult::HOSTNAME_MISMATCH;
#endif
        case X509_V_ERR_CERT_CHAIN_TOO_LONG:
        case X509_V_ERR_PATH_LENGTH_EXCEEDED: return CertVerifyResult::CHAIN_TOO_LONG;
        case X509_V_ERR_INVALID_CA: return CertVerifyResult::INVALID_CA;
        case X509_V_ERR_INVALID_PURPOSE: return CertVerifyResult::INVALID_PURPOSE;
        default: return CertVerifyResult::UNKNOWN_ERROR;
    }
}

const char* certVerifyResultText(CertVerifyResult result) {
    switch (result) {
        case CertVerifyResult::OK: return "certificate valid";
        case CertVerifyResult::EXPIRED: return "the certificate has expired";
        case CertVerifyResult::NOT_YET_VALID: return "the certificate is not valid yet";
        case CertVerifyResult::REVOKED: return "the certificate has been revoked";
        case CertVerifyResult::UNTRUSTED_ROOT: return "the certificate is not issued by a trusted authority";
        case CertVerifyResult::HOSTNAME_MISMATCH: return "the certificate is for a different site";
        case CertVerifyResult::SELF_SIGNED: return "the certificate is self-signed";
        case CertVerifyResult::CHAIN_TOO_LONG: return "the certificate chain is too long";
        case CertVerifyResult::INVALID_CA: return "an issuer in the chain is not a certificate authority";
        case CertVerifyResult::INVALID_PURPOSE: return "the certificate is not for web servers";
        default: return "the certificate could not be verified";
    }
}

void SSLContext::SSLSocket::noteWait(int result) {
    const int err = result > 0 ? SSL_ERROR_NONE : SSL_get_error(static_cast<SSL*>(ssl_), result);
    waitsFor_ = err == SSL_ERROR_WANT_READ ? WaitsFor::Read
              : err == SSL_ERROR_WANT_WRITE ? WaitsFor::Write : WaitsFor::Nothing;
}

bool SSLContext::SSLSocket::connect(const std::string& hostname, const std::string& sessionKey,
                                    const std::function<bool(bool forWrite)>& wait) {
    if (!ssl_) return false;

    SSL* ssl = static_cast<SSL*>(ssl_);

    // Set hostname for SNI (Server Name Indication) - required for modern HTTPS
    SSL_set_tlsext_host_name(ssl, hostname.c_str());

    // Set hostname for verification (only used if verification is enabled)
    if (verifyCertificate_) {
        SSL_set1_host(ssl, hostname.c_str());
    }

    // Resume a verified session for this host if we have one
    sessionKey_ = sessionKey;
    if (verifyCertificate_ && !sessionKey_.empty()) {
        if (SSL_SESSION* session = SessionCacheAccess::instance().find(sessionKey_)) {
            SSL_set_session(ssl, session);
            SSL_SESSION_free(session);
        }
    }

    // The caller waits for itself, so no call may go on by itself either: else
    // one SSL_read() lasts for as long as the peer sends records without data
    if (wait) SSL_clear_mode(ssl, SSL_MODE_AUTO_RETRY);

    // Perform TLS handshake
    int result = 0;
    do {
        ERR_clear_error();   // (what an earlier call left would count as this one's)
        result = SSL_connect(ssl);
        noteWait(result);
    } while (waitsFor_ != WaitsFor::Nothing && wait && wait(waitsFor_ == WaitsFor::Write));
    // The verification result explains a refused certificate (expired, wrong
    // host, unknown issuer), whether or not the handshake went through
    verifyResult_ = mapVerifyResult(SSL_get_verify_result(ssl));
    if (result != 1) {
        int err = SSL_get_error(ssl, result);
        unsigned long errCode = ERR_get_error();
        char errBuf[256];
        ERR_error_string_n(errCode, errBuf, sizeof(errBuf));
        std::cerr << "[SSL] Handshake failed with " << hostname << ": " << errBuf << " (err=" << err;
        if (verifyResult_ != CertVerifyResult::OK) std::cerr << ", " << certVerifyResultText(verifyResult_);
        std::cerr << ")" << std::endl;
        // A handshake that failed before the certificate was checked
        if (verifyResult_ == CertVerifyResult::OK) verifyResult_ = CertVerifyResult::UNKNOWN_ERROR;
        return false;
    }
    
    // With verification off (only a caller that asks for it, never the
    // browser), a completed handshake is enough
    if (!verifyCertificate_) {
        if (verifyResult_ != CertVerifyResult::OK) {
            std::cerr << "[SSL] Certificate verification skipped, result=" 
                      << static_cast<int>(verifyResult_) << std::endl;
        }
        return true;  // SSL connection established, verification bypassed
    }
    
    // Verification is enabled - require OK result
    return verifyResult_ == CertVerifyResult::OK;
}

bool SSLContext::SSLSocket::accept() {
    if (!ssl_) return false;
    return SSL_accept(static_cast<SSL*>(ssl_)) == 1;
}

int SSLContext::SSLSocket::read(void* buffer, size_t size) {
    if (!ssl_) return -1;
    
    SSL* ssl = static_cast<SSL*>(ssl_);
    ERR_clear_error();
    int result = SSL_read(ssl, buffer, static_cast<int>(size));
    noteWait(result);
    
    if (result <= 0) {
        int err = SSL_get_error(ssl, result);
        switch (err) {
            case SSL_ERROR_WANT_READ:
            case SSL_ERROR_WANT_WRITE:
                // No data yet: waitsFor() tells it from the end of the stream
                return 0;
            case SSL_ERROR_ZERO_RETURN:
                // Clean TLS shutdown - connection closed
                return 0;
            case SSL_ERROR_SYSCALL:
                // In OpenSSL 3.0+, unexpected EOF is reported as syscall error
                // If errno is 0, it's just an EOF (server closed without proper TLS shutdown)
                if (errno == 0) {
                    // Treat as EOF - many servers don't do proper TLS shutdown
                    return 0;
                }
                std::cerr << "[SSL Read] Syscall error: " << errno << std::endl;
                return -1;
            case SSL_ERROR_SSL:
                // Check for the specific "unexpected eof" error
                // In OpenSSL 3.0+, this is common when server closes abruptly
                {
                    unsigned long errCode = ERR_peek_error();
                    // 0x0A000126 = SSL routines::unexpected eof while reading
                    if (ERR_GET_REASON(errCode) == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
                        // Treat as EOF rather than error - server just closed
                        ERR_clear_error();
                        return 0;
                    }
                }
                std::cerr << "[SSL Read] SSL error: " << getLastError() << std::endl;
                return -1;
            default:
                return -1;
        }
    }
    
    return result;
}

int SSLContext::SSLSocket::write(const void* buffer, size_t size) {
    if (!ssl_) return -1;
    ERR_clear_error();
    const int result = SSL_write(static_cast<SSL*>(ssl_), buffer, static_cast<int>(size));
    noteWait(result);
    return result;
}

size_t SSLContext::SSLSocket::pending() const {
    if (!ssl_) return 0;
    int n = SSL_pending(static_cast<SSL*>(ssl_));
    return n > 0 ? static_cast<size_t>(n) : 0;
}

void SSLContext::SSLSocket::close() {
    if (ssl_) {
        SSL* ssl = static_cast<SSL*>(ssl_);
        SSL_set_app_data(ssl, nullptr);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        ssl_ = nullptr;
    }
}

SSLConnectionInfo SSLContext::SSLSocket::getConnectionInfo() const {
    SSLConnectionInfo info;
    
    if (!ssl_) return info;
    
    SSL* ssl = static_cast<SSL*>(ssl_);
    
    // Protocol version
    int version = SSL_version(ssl);
    switch (version) {
        case TLS1_VERSION: info.version = TLSVersion::TLS_1_0; break;
        case TLS1_1_VERSION: info.version = TLSVersion::TLS_1_1; break;
        case TLS1_2_VERSION: info.version = TLSVersion::TLS_1_2; break;
        case TLS1_3_VERSION: info.version = TLSVersion::TLS_1_3; break;
    }
    
    // Cipher
    const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
    if (cipher) {
        info.cipherSuite = SSL_CIPHER_get_name(cipher);
        info.cipherStrength = SSL_CIPHER_get_bits(cipher, nullptr);
    }
    
    // Session reused
    info.sessionReused = SSL_session_reused(ssl) != 0;
    
    return info;
}

CertVerifyResult SSLContext::SSLSocket::getVerifyResult() const {
    return verifyResult_;
}

// =============================================================================
// Global Instance
// =============================================================================

namespace {
// OpenSSL frees its global state from an atexit handler unless its first
// initialization says not to. Threads that outlive main (the update check,
// page loads) may still be setting up or using TLS then, so OpenSSL is
// initialized before main runs, without that handler; the process exit
// gives the memory back
#ifdef OPENSSL_INIT_NO_ATEXIT
const bool g_openSslInitialized = [] {
    OPENSSL_init_crypto(OPENSSL_INIT_NO_ATEXIT, nullptr);
    return true;
}();
#endif
}  // namespace

SSLContext& getSSLContext() {
    // Made once even when several threads ask first at the same time, and
    // never destroyed: a detached thread may use it while the program exits
    static SSLContext* instance = [] {
        auto* context = new SSLContext();
        context->initialize();
        return context;
    }();
    return *instance;
}

} // namespace Zepra::Networking
