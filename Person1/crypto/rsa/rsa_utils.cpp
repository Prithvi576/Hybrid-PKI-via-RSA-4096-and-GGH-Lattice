#include "crypto_api.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/pem.h>

#include <array>
#include <iomanip>
#include <sstream>
#include <stdexcept>

using namespace std;

namespace hybrid_pki {

bool RSAKeyPair::has_private_key() const noexcept { return static_cast<bool>(private_handle); }
bool RSAKeyPair::has_public_key() const noexcept { return static_cast<bool>(public_handle); }

string opensslError(const char* context) {
    const unsigned long code = ERR_get_error();
    array<char, 256> text{};
    if (code != 0) {
        ERR_error_string_n(code, text.data(), text.size());
    }
    return string(context) + (code == 0 ? " failed" : ": " + string(text.data()));
}

string rsaPublicFingerprint(void* opaque_key) {
    auto* key = static_cast<EVP_PKEY*>(opaque_key);
    if (key == nullptr) {
        throw invalid_argument("RSA public key is missing");
    }

    unsigned char* der = nullptr;
    const int der_length = i2d_PUBKEY(key, &der);
    if (der_length <= 0 || der == nullptr) {
        throw runtime_error(opensslError("RSA public key encoding"));
    }

    array<unsigned char, EVP_MAX_MD_SIZE> digest{};
    unsigned int digest_length = 0;
    const int digest_ok = EVP_Digest(der, static_cast<size_t>(der_length), digest.data(),
                                     &digest_length, EVP_sha256(), nullptr);
    OPENSSL_free(der);
    if (digest_ok != 1) {
        throw runtime_error(opensslError("RSA fingerprint"));
    }

    ostringstream output;
    output << hex << setfill('0');
    for (unsigned int index = 0; index < 10 && index < digest_length; ++index) {
        output << setw(2) << static_cast<unsigned int>(digest[index]);
    }
    return output.str();
}

RSAKeyPair loadRSAPrivateKey(const string& path) {
    BIO* bio = BIO_new_file(path.c_str(), "rb");
    if (!bio) {
        throw runtime_error("Failed to open RSA private key file: " + path);
    }
    unique_ptr<BIO, decltype(&BIO_free)> bio_ptr(bio, BIO_free);

    EVP_PKEY* raw_key = PEM_read_bio_PrivateKey(bio_ptr.get(), nullptr, nullptr, nullptr);
    if (!raw_key) {
        throw runtime_error(opensslError(("Reading RSA private key from " + path).c_str()));
    }

    shared_ptr<void> private_key(raw_key, [](void* value) {
        EVP_PKEY_free(static_cast<EVP_PKEY*>(value));
    });

    if (EVP_PKEY_up_ref(raw_key) != 1) {
        throw runtime_error(opensslError("RSA public-key reference"));
    }
    shared_ptr<void> public_key(raw_key, [](void* value) {
        EVP_PKEY_free(static_cast<EVP_PKEY*>(value));
    });

    RSAKeyPair result;
    result.private_handle = move(private_key);
    result.public_handle = move(public_key);
    result.public_fingerprint = rsaPublicFingerprint(result.public_handle.get());
    return result;
}

}  // namespace hybrid_pki
