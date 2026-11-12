#ifndef SAFEHERON_CRYPTO_AUTH_ENC_H
#define SAFEHERON_CRYPTO_AUTH_ENC_H

#include "crypto-suites/crypto-bn/bn.h"
#include "crypto-suites/crypto-curve/curve_point.h"


namespace safeheron {
namespace ecies {

class AuthEnc{
private:
    safeheron::curve::CurveType curve_type_;
public:
    AuthEnc(){ curve_type_ = safeheron::curve::CurveType::P256; }
    void set_curve_type(safeheron::curve::CurveType curve_type);
    bool Encrypt(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const std::string &in_plain, std::string &out_cypher);
    bool Encrypt(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const unsigned char *in_plain, size_t in_plain_len, unsigned char **out_cypher, size_t *out_cypher_len);
    bool Decrypt(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const std::string &in_cypher, std::string &out_plain);
    bool Decrypt(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const unsigned char *in_cypher, size_t in_cypher_len, unsigned char **out_plain, size_t *out_plain_len);
    // EncryptS / DecryptS: "S" = Signature-binds-receiver-pubkey.
    // The ECDSA digest covers SHA256("SFH-AuthEnc-v1" || M || len(M) || pub33),
    // where len(M) = 8-byte big-endian bit length of M.
    // Prevents cross-recipient message replay.  The binding guarantee is complete
    // only after the legacy Encrypt/Decrypt path is fully retired.
    bool EncryptS(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const std::string &in_plain, std::string &out_cypher);
    bool EncryptS(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const unsigned char *in_plain, size_t in_plain_len, unsigned char **out_cypher, size_t *out_cypher_len);
    bool DecryptS(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const std::string &in_cypher, std::string &out_plain);
    bool DecryptS(const safeheron::bignum::BN &local_priv, const safeheron::curve::CurvePoint &remote_pub, const unsigned char *in_cypher, size_t in_cypher_len, unsigned char **out_plain, size_t *out_plain_len);

};

}
}


#endif //SAFEHERON_CRYPTO_AUTH_ENC_H
