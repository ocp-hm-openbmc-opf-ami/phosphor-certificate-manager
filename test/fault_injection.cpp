#include "fault_injection.hpp"

#include <dlfcn.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <signal.h>
#include <unistd.h>

#include <cstdio>
#include <map>
#include <string>

namespace
{

struct Arm
{
    int skip = 0;
    bool active = false;
};

thread_local std::map<std::string, Arm> arms;
thread_local bool verifyErrorSet = false;
thread_local int verifyError = 0;

// True if the calling code is part of the OpenSSL libraries themselves; they
// call each other through the same entry points, and failing those internal
// calls would only test the library, not the application.
bool fromLibrary(void* caller)
{
    Dl_info info{};
    if (dladdr(caller, &info) == 0 || info.dli_fname == nullptr)
    {
        return false;
    }
    std::string file{info.dli_fname};
    return file.find("libcrypto") != std::string::npos ||
           file.find("libssl") != std::string::npos;
}

// True if this call is the one that should fail.
bool hit(const char* name, void* caller)
{
    if (fromLibrary(caller))
    {
        return false;
    }
    auto it = arms.find(name);
    if (it == arms.end() || !it->second.active)
    {
        return false;
    }
    if (it->second.skip > 0)
    {
        --it->second.skip;
        return false;
    }
    it->second.active = false;
    return true;
}

template <typename Fn>
Fn real(const char* name)
{
    return reinterpret_cast<Fn>(dlsym(RTLD_NEXT, name));
}

} // namespace

namespace fault
{

void arm(const std::string& function, int skip)
{
    arms[function] = Arm{skip, true};
}

void clear()
{
    arms.clear();
    verifyErrorSet = false;
}

void overrideVerifyError(int error)
{
    verifyErrorSet = true;
    verifyError = error;
}

bool works()
{
    arm("X509_new");
    X509* x = X509_new();
    clear();
    if (x != nullptr)
    {
        X509_free(x);
        return false;
    }
    return true;
}

} // namespace fault

// The wrappers are bound to the library symbol names with assembler labels so
// that no declaration in the OpenSSL or C library headers can conflict.
extern "C"
{
X509* fi_X509_new() __asm__("X509_new");
X509_STORE* fi_X509_STORE_new() __asm__("X509_STORE_new");
X509_LOOKUP* fi_X509_STORE_add_lookup(X509_STORE*, X509_LOOKUP_METHOD*) __asm__(
    "X509_STORE_add_lookup");
X509_STORE_CTX* fi_X509_STORE_CTX_new() __asm__("X509_STORE_CTX_new");
int fi_X509_STORE_CTX_init(X509_STORE_CTX*, X509_STORE*, X509*,
                           STACK_OF(X509) *) __asm__("X509_STORE_CTX_init");
int fi_X509_verify_cert(X509_STORE_CTX*) __asm__("X509_verify_cert");
int fi_X509_STORE_CTX_get_error(const X509_STORE_CTX*) __asm__(
    "X509_STORE_CTX_get_error");
int fi_SSL_CTX_use_certificate(SSL_CTX*,
                               X509*) __asm__("SSL_CTX_use_certificate");
EVP_PKEY* fi_X509_get_pubkey(X509*) __asm__("X509_get_pubkey");
BIO* fi_BIO_new_file(const char*, const char*) __asm__("BIO_new_file");
BIO* fi_BIO_new(const BIO_METHOD*) __asm__("BIO_new");
EVP_PKEY* fi_PEM_read_bio_PrivateKey(BIO*, EVP_PKEY**, pem_password_cb*,
                                     void*) __asm__("PEM_read_bio_PrivateKey");
int fi_PEM_write_PrivateKey(FILE*, const EVP_PKEY*, const EVP_CIPHER*,
                            const unsigned char*, int, pem_password_cb*,
                            void*) __asm__("PEM_write_PrivateKey");
EVP_PKEY_CTX* fi_EVP_PKEY_CTX_new_id(int,
                                     ENGINE*) __asm__("EVP_PKEY_CTX_new_id");
EVP_PKEY_CTX* fi_EVP_PKEY_CTX_new_from_pkey(
    OSSL_LIB_CTX*, EVP_PKEY*,
    const char*) __asm__("EVP_PKEY_CTX_new_from_pkey");
int fi_EVP_PKEY_keygen_init(EVP_PKEY_CTX*) __asm__("EVP_PKEY_keygen_init");
int fi_EVP_PKEY_keygen(EVP_PKEY_CTX*, EVP_PKEY**) __asm__("EVP_PKEY_keygen");
int fi_EVP_PKEY_paramgen_init(EVP_PKEY_CTX*) __asm__("EVP_PKEY_paramgen_init");
int fi_EVP_PKEY_paramgen(EVP_PKEY_CTX*,
                         EVP_PKEY**) __asm__("EVP_PKEY_paramgen");
int fi_X509_REQ_set_pubkey(X509_REQ*, EVP_PKEY*) __asm__("X509_REQ_set_pubkey");
int fi_X509_REQ_sign(X509_REQ*, EVP_PKEY*,
                     const EVP_MD*) __asm__("X509_REQ_sign");
pid_t fi_fork() __asm__("fork");
int fi_sigemptyset(sigset_t*) __asm__("sigemptyset");
int fi_sigaddset(sigset_t*, int) __asm__("sigaddset");
int fi_sigprocmask(int, const sigset_t*, sigset_t*) __asm__("sigprocmask");

X509* fi_X509_new()
{
    if (hit("X509_new", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<X509* (*)()>("X509_new")();
}

X509_STORE* fi_X509_STORE_new()
{
    if (hit("X509_STORE_new", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<X509_STORE* (*)()>("X509_STORE_new")();
}

X509_LOOKUP* fi_X509_STORE_add_lookup(X509_STORE* s, X509_LOOKUP_METHOD* m)
{
    if (hit("X509_STORE_add_lookup", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<X509_LOOKUP* (*)(X509_STORE*, X509_LOOKUP_METHOD*)>(
        "X509_STORE_add_lookup")(s, m);
}

X509_STORE_CTX* fi_X509_STORE_CTX_new()
{
    if (hit("X509_STORE_CTX_new", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<X509_STORE_CTX* (*)()>("X509_STORE_CTX_new")();
}

int fi_X509_STORE_CTX_init(X509_STORE_CTX* c, X509_STORE* s, X509* x,
                           STACK_OF(X509) * chain)
{
    if (hit("X509_STORE_CTX_init", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(X509_STORE_CTX*, X509_STORE*, X509*, STACK_OF(X509)*)>(
        "X509_STORE_CTX_init")(c, s, x, chain);
}

int fi_X509_verify_cert(X509_STORE_CTX* c)
{
    if (hit("X509_verify_cert", __builtin_return_address(0)))
    {
        return -1;
    }
    return real<int (*)(X509_STORE_CTX*)>("X509_verify_cert")(c);
}

int fi_X509_STORE_CTX_get_error(const X509_STORE_CTX* c)
{
    if (verifyErrorSet)
    {
        return verifyError;
    }
    return real<int (*)(const X509_STORE_CTX*)>("X509_STORE_CTX_get_error")(c);
}

int fi_SSL_CTX_use_certificate(SSL_CTX* c, X509* x)
{
    if (hit("SSL_CTX_use_certificate", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(SSL_CTX*, X509*)>("SSL_CTX_use_certificate")(c, x);
}

EVP_PKEY* fi_X509_get_pubkey(X509* x)
{
    if (hit("X509_get_pubkey", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<EVP_PKEY* (*)(X509*)>("X509_get_pubkey")(x);
}

BIO* fi_BIO_new_file(const char* f, const char* m)
{
    if (hit("BIO_new_file", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<BIO* (*)(const char*, const char*)>("BIO_new_file")(f, m);
}

BIO* fi_BIO_new(const BIO_METHOD* m)
{
    if (hit("BIO_new", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<BIO* (*)(const BIO_METHOD*)>("BIO_new")(m);
}

EVP_PKEY* fi_PEM_read_bio_PrivateKey(BIO* b, EVP_PKEY** k, pem_password_cb* cb,
                                     void* u)
{
    if (hit("PEM_read_bio_PrivateKey", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<EVP_PKEY* (*)(BIO*, EVP_PKEY**, pem_password_cb*, void*)>(
        "PEM_read_bio_PrivateKey")(b, k, cb, u);
}

int fi_PEM_write_PrivateKey(FILE* f, const EVP_PKEY* k, const EVP_CIPHER* c,
                            const unsigned char* kstr, int klen,
                            pem_password_cb* cb, void* u)
{
    if (hit("PEM_write_PrivateKey", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(FILE*, const EVP_PKEY*, const EVP_CIPHER*,
                        const unsigned char*, int, pem_password_cb*, void*)>(
        "PEM_write_PrivateKey")(f, k, c, kstr, klen, cb, u);
}

EVP_PKEY_CTX* fi_EVP_PKEY_CTX_new_id(int id, ENGINE* e)
{
    if (hit("EVP_PKEY_CTX_new_id", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<EVP_PKEY_CTX* (*)(int, ENGINE*)>("EVP_PKEY_CTX_new_id")(id, e);
}

EVP_PKEY_CTX* fi_EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX* l, EVP_PKEY* k,
                                            const char* q)
{
    if (hit("EVP_PKEY_CTX_new_from_pkey", __builtin_return_address(0)))
    {
        return nullptr;
    }
    return real<EVP_PKEY_CTX* (*)(OSSL_LIB_CTX*, EVP_PKEY*, const char*)>(
        "EVP_PKEY_CTX_new_from_pkey")(l, k, q);
}

int fi_EVP_PKEY_keygen_init(EVP_PKEY_CTX* c)
{
    if (hit("EVP_PKEY_keygen_init", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(EVP_PKEY_CTX*)>("EVP_PKEY_keygen_init")(c);
}

int fi_EVP_PKEY_keygen(EVP_PKEY_CTX* c, EVP_PKEY** k)
{
    if (hit("EVP_PKEY_keygen", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(EVP_PKEY_CTX*, EVP_PKEY**)>("EVP_PKEY_keygen")(c, k);
}

int fi_EVP_PKEY_paramgen_init(EVP_PKEY_CTX* c)
{
    if (hit("EVP_PKEY_paramgen_init", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(EVP_PKEY_CTX*)>("EVP_PKEY_paramgen_init")(c);
}

int fi_EVP_PKEY_paramgen(EVP_PKEY_CTX* c, EVP_PKEY** k)
{
    if (hit("EVP_PKEY_paramgen", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(EVP_PKEY_CTX*, EVP_PKEY**)>("EVP_PKEY_paramgen")(c, k);
}

int fi_X509_REQ_set_pubkey(X509_REQ* r, EVP_PKEY* k)
{
    if (hit("X509_REQ_set_pubkey", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(X509_REQ*, EVP_PKEY*)>("X509_REQ_set_pubkey")(r, k);
}

int fi_X509_REQ_sign(X509_REQ* r, EVP_PKEY* k, const EVP_MD* md)
{
    if (hit("X509_REQ_sign", __builtin_return_address(0)))
    {
        return 0;
    }
    return real<int (*)(X509_REQ*, EVP_PKEY*, const EVP_MD*)>(
        "X509_REQ_sign")(r, k, md);
}

pid_t fi_fork()
{
    if (hit("fork", __builtin_return_address(0)))
    {
        return -1;
    }
    return real<pid_t (*)()>("fork")();
}

int fi_sigemptyset(sigset_t* s)
{
    if (hit("sigemptyset", __builtin_return_address(0)))
    {
        return -1;
    }
    return real<int (*)(sigset_t*)>("sigemptyset")(s);
}

int fi_sigaddset(sigset_t* s, int sig)
{
    if (hit("sigaddset", __builtin_return_address(0)))
    {
        return -1;
    }
    return real<int (*)(sigset_t*, int)>("sigaddset")(s, sig);
}

int fi_sigprocmask(int how, const sigset_t* set, sigset_t* old)
{
    if (hit("sigprocmask", __builtin_return_address(0)))
    {
        return -1;
    }
    return real<int (*)(int, const sigset_t*, sigset_t*)>(
        "sigprocmask")(how, set, old);
}

} // extern "C"
