
#ifndef SM2_H
#define SM2_H

#include "sm2_field.h"
#include "../bigint/bigint.h"
#include <cstdint>
#include <vector>
#include <array>
#include <algorithm>
#include <optional>
#include <stdexcept>
#include <utility>

#include "random.h"
#include "../sm3/sm3.h"
#include "../sm3/sm3_kdf.h"

class SM2 {
public:
    using BigInt = crypto::BigInt;
    using byte = uint8_t;
    using Bytes = std::vector<byte>;
    using Digest = SM3::Digest;

    // ==============================
    // 1. 数据结构
    // ==============================

    struct Point {
        BigInt x = 0;
        BigInt y = 0;
        bool infinity = true;

        bool operator==(const Point& Q) const {
            if (infinity || Q.infinity) {
                return infinity && Q.infinity;
            }

            return x == Q.x && y == Q.y;
        }

        bool operator!=(const Point& Q) const {
            return !(*this == Q);
        }
    };

    struct KeyPair {
        BigInt d;
        Point P;
    };

    struct Ciphertext {
        Point C1;
        Digest C3;
        Bytes C2;
    };

private:
    // ==============================
    // 2. SM2 标准曲线参数
    // ==============================

    const BigInt p_{
        "0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF"
        "FFFFFFFF00000000FFFFFFFFFFFFFFFF"
    };

    const BigInt a_{
        "0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF"
        "FFFFFFFF00000000FFFFFFFFFFFFFFFC"
    };

    const BigInt b_{
        "0x28E9FA9E9D9F5E344D5A9E4BCF6509A7"
        "F39789F515AB8F92DDBCBD414D940E93"
    };

    const BigInt n_{
        "0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF"
        "7203DF6B21C6052B53BBF40939D54123"
    };

    const Point G_{
        BigInt(
            "0x32C4AE2C1F1981195F9904466A39C994"
            "8FE30BBFF2660BE1715A4589334C74C7"
        ),
        BigInt(
            "0xBC3736A2F4F6779C59BDCEE36B692153"
            "D0A9877CC62A474002DF32E52139F0A0"
        ),
        false
    };

    // ==============================
    // 3. 基础工具函数
    // ==============================

    // 非负取模
    static BigInt mod(
        BigInt x,
        const BigInt& m
    ) {
        x %= m;

        if (x < 0) {
            x += m;
        }

        return x;
    }

    // 优化后的扩展欧几里得算法
    static BigInt modInv(
        BigInt x,
        const BigInt& m
    ) {
        x = mod(x, m);

        BigInt r0 = m, r1 = x;
        BigInt t0 = 0, t1 = 1;

        while (r1 != 0) {

            // 同时获得商和余数
            auto [q, r2] = BigInt::divRem(r0, r1);

            BigInt t2 = t0 - q * t1;

            // 使用移动语义，减少 vector 复制
            r0 = std::move(r1);
            r1 = std::move(r2);

            t0 = std::move(t1);
            t1 = std::move(t2);
        }

        if (r0 != 1) {
            throw std::invalid_argument(
                "Modular inverse does not exist"
            );
        }

        return mod(t0, m);
    }

    // 字节数组异或
    static Bytes xorBytes(
        const Bytes& X,
        const Bytes& Y
    ) {
        if (X.size() != Y.size()) {
            throw std::invalid_argument(
                "XOR length mismatch"
            );
        }

        Bytes Z(X.size());

        for (std::size_t i = 0;
             i < X.size(); i++) {

            Z[i] = X[i] ^ Y[i];
        }

        return Z;
    }

    // 判断 KDF 输出是否全零
    static bool allZero(const Bytes& data) {
        unsigned int result = 0;

        for (byte b : data) {
            result |= b;
        }

        return result == 0;
    }

    // 比较两个 SM3 杂凑值
    static bool equalDigest(
        const Digest& X,
        const Digest& Y
    ) {
        unsigned int diff = 0;

        for (std::size_t i = 0;
             i < X.size(); i++) {

            diff |= X[i] ^ Y[i];
        }

        return diff == 0;
    }

    // 计算 C3 = SM3(x2 || M || y2)
    static Digest makeC3(
        const Point& S,
        const Bytes& message
    ) {
        Bytes data = intToBytes(S.x);
        Bytes y = intToBytes(S.y);

        data.insert(
            data.end(),
            message.begin(),
            message.end()
        );

        data.insert(
            data.end(),
            y.begin(),
            y.end()
        );

        return SM3::hash(data);
    }

    // 定义 Jacobian 点
    using F = SM2Field;
    using Elem = F::Elem;

    struct JPoint {
        Elem X{};
        Elem Y{};
        Elem Z{};

        bool infinity() const {
            return F::isZero(Z);
        }
    };

    // Jacobian 倍点函数
    static JPoint jacobianDouble(const JPoint& P) {

        if (P.infinity() || F::isZero(P.Y)) {
            return JPoint{};
        }

        Elem delta = F::sqr(P.Z);
        Elem gamma = F::sqr(P.Y);

        Elem beta = F::mul(P.X, gamma);

        Elem alpha = F::triple(
            F::mul(
                F::sub(P.X, delta),
                F::add(P.X, delta)
            )
        );

        Elem X3 = F::sub(
            F::sqr(alpha),
            F::eight(beta)
        );

        Elem Y3 = F::sub(
            F::mul(
                alpha,
                F::sub(F::four(beta), X3)
            ),
            F::eight(F::sqr(gamma))
        );

        Elem Z3 = F::twice(
            F::mul(P.Y, P.Z)
        );

        return JPoint{X3, Y3, Z3};
    }

    // 实现 Jacobian 混合坐标点加法
    static JPoint jacobianAddMixed(
        const JPoint& P,
        const Elem& x2,
        const Elem& y2
    ) {
        if (P.infinity()) {
            return JPoint{x2, y2, F::one()};
        }

        Elem Z1Z1 = F::sqr(P.Z);

        Elem U2 = F::mul(x2, Z1Z1);

        Elem S2 = F::mul(
            y2,
            F::mul(P.Z, Z1Z1)
        );

        Elem H = F::sub(U2, P.X);

        Elem r = F::sub(S2, P.Y);

        // 特殊点处理
        if (F::isZero(H)) {

            if (F::isZero(r)) {
                return jacobianDouble(P);
            }

            return JPoint{};
        }

        Elem HH = F::sqr(H);
        Elem HHH = F::mul(H, HH);

        Elem V = F::mul(P.X, HH);

        Elem X3 = F::sub(
            F::sub(F::sqr(r), HHH),
            F::twice(V)
        );

        Elem Y3 = F::sub(
            F::mul(r, F::sub(V, X3)),
            F::mul(P.Y, HHH)
        );

        Elem Z3 = F::mul(P.Z, H);

        return JPoint{X3, Y3, Z3};
    }


    // 将 Jacobian 坐标转换回普通坐标
    static Point toAffine(const JPoint& P) {

        if (P.infinity()) {
            return Point{};
        }

        // 整个标量乘法唯一的一次模逆
        Elem zInv = F::inverse(P.Z);

        Elem zInv2 = F::sqr(zInv);

        Elem zInv3 = F::mul(zInv2, zInv);

        Elem x = F::mul(P.X, zInv2);
        Elem y = F::mul(P.Y, zInv3);

        return Point{
            F::toBigInt(x),
            F::toBigInt(y),
            false
        };
    }



public:
    SM2() = default;

    const BigInt& getP() const { return p_; }
    const BigInt& getA() const { return a_; }
    const BigInt& getB() const { return b_; }
    const BigInt& getN() const { return n_; }
    const Point& getG() const { return G_; }

    // ==============================
    // 4. 大整数与字节数组转换
    // ==============================

    // 大整数转固定 32 字节大端序
    static Bytes intToBytes(BigInt x) {
        if (x < 0 || x >= (BigInt(1) << 256)) {
            throw std::invalid_argument(
                "Integer out of range"
            );
        }

        Bytes result(32);

        for (int i = 31; i >= 0; i--) {

            result[i] = x.lowByte();

            x >>= 8;
        }

        return result;
    }

    // 大端序字节数组转大整数
    static BigInt bytesToInt(
        const Bytes& data
    ) {
        BigInt result = 0;

        for (byte b : data) {
            result <<= 8;
            result += b;
        }

        return result;
    }

    // ==============================
    // 5. 椭圆曲线点运算
    // ==============================

    bool isOnCurve(const Point& P) const {
        if (P.infinity) {
            return true;
        }

        if (P.x < 0 || P.x >= p_ ||
            P.y < 0 || P.y >= p_) {
            return false;
        }

        BigInt left = mod(P.y * P.y, p_);

        BigInt right = mod(
            P.x * P.x * P.x
            + a_ * P.x + b_,
            p_
        );

        return left == right;
    }

    // 求负点 -P
    Point negate(const Point& P) const {
        if (P.infinity) {
            return P;
        }

        return Point{
            P.x,
            mod(-P.y, p_),
            false
        };
    }

    // 点加法
    // 要求输入为合法曲线群元素
    Point add(
        const Point& P,
        const Point& Q
    ) const {
        if (P.infinity) return Q;
        if (Q.infinity) return P;

        // P + (-P) = O
        if (P.x == Q.x &&
            mod(P.y + Q.y, p_) == 0) {

            return Point{};
        }

        BigInt lambda;

        if (P == Q) {

            // 倍点斜率
            lambda = mod(
                (3 * P.x * P.x + a_) *
                modInv(2 * P.y, p_),
                p_
            );

        } else {

            // 普通点加斜率
            lambda = mod(
                (Q.y - P.y) *
                modInv(Q.x - P.x, p_),
                p_
            );
        }

        BigInt x3 = mod(
            lambda * lambda - P.x - Q.x,
            p_
        );

        BigInt y3 = mod(
            lambda * (P.x - x3) - P.y,
            p_
        );

        return Point{x3, y3, false};
    }

    // 倍点
    Point doublePoint(const Point& P) const {
        return add(P, P);
    }

    // 点减法
    Point sub(
        const Point& P,
        const Point& Q
    ) const {
        return add(P, negate(Q));
    }

    // 标量乘法：从最高位开始的倍加算法
    Point mul(BigInt k, Point P) const {

        if (k == 0 || P.infinity) {
            return Point{};
        }

        if (k < 0) {
            k = -k;
            P = negate(P);
        }

        // 提取标量的二进制表示
        std::vector<bool> bits;

        while (k != 0) {
            bits.push_back(k.isOdd());

            k >>= 1;
        }

        // 原始点转换到 Montgomery 域
        Elem x = F::fromBigInt(P.x);
        Elem y = F::fromBigInt(P.y);

        // 初始结果为无穷远点
        JPoint result{};

        // 从最高位开始处理
        for (std::size_t i = bits.size(); i > 0; i--) {

            // result = 2 * result
            result = jacobianDouble(result);

            // 如果当前位为 1，则加上原始点
            if (bits[i - 1]) {
                result = jacobianAddMixed(
                    result, x, y
                );
            }
        }

        // 最后转换回普通仿射坐标
        return toAffine(result);
    }

    // 计算 kG
    Point mulG(const BigInt& k) const {
        return mul(k, G_);
    }

    // 验证外部输入的公钥或协议点
    bool validatePublicPoint(
        const Point& P
    ) const {
        return !P.infinity &&
               isOnCurve(P) &&
               mul(n_, P).infinity;
    }

    // 原始坐标编码：x || y
    // 共 64 字节，用于 KDF 和 OT
    Bytes encodePoint(const Point& P) const {
        if (P.infinity || !isOnCurve(P)) {
            throw std::invalid_argument(
                "Invalid curve point"
            );
        }

        Bytes result = intToBytes(P.x);
        Bytes y = intToBytes(P.y);

        result.insert(
            result.end(), y.begin(), y.end()
        );

        return result;
    }

    // 从 64 字节坐标恢复曲线点
    Point decodePoint(const Bytes& data) const {
        if (data.size() != 64) {
            throw std::invalid_argument(
                "Invalid point encoding"
            );
        }

        Bytes x(
            data.begin(),
            data.begin() + 32
        );

        Bytes y(
            data.begin() + 32,
            data.end()
        );

        Point P{
            bytesToInt(x),
            bytesToInt(y),
            false
        };

        if (!validatePublicPoint(P)) {
            throw std::invalid_argument(
                "Invalid public point"
            );
        }

        return P;
    }

    // ==============================
    // 6. 随机数与密钥生成
    // ==============================

    bool validScalar(const BigInt& k) const {
        return k > 0 && k < n_;
    }

    // 拒绝采样生成 [1, n-1] 中的整数
    BigInt randomScalar() const {
        while (true) {
            BigInt k = bytesToInt(
                CryptoRandom::bytes(32)
            );

            if (validScalar(k)) {
                return k;
            }
        }
    }

    // 根据私钥计算公钥
    Point publicKey(const BigInt& d) const {
        if (!validScalar(d)) {
            throw std::invalid_argument(
                "Invalid private key"
            );
        }

        return mulG(d);
    }

    // 生成一对加密用途的 SM2 密钥
    KeyPair generateKeyPair() const {
        BigInt d = randomScalar();

        Point P = mulG(d);

        return KeyPair{d, P};
    }

    // ==============================
    // 7. SM2 公钥加密和私钥解密
    // ==============================

    // SM2 公钥加密
    Ciphertext encrypt(
        const Bytes& M,
        const Point& P
    ) const {

        if (M.empty()) {
            throw std::invalid_argument(
                "Empty plaintext is not supported"
            );
        }

        // 验证接收方公钥
        if (!validatePublicPoint(P)) {
            throw std::invalid_argument(
                "Invalid public key"
            );
        }

        while (true) {

            // A1: 随机生成 k
            BigInt k = randomScalar();

            // A2: C1 = kG
            Point C1 = mulG(k);

            // A3: 计算共享秘密 S = kP
            Point S = mul(k, P);

            if (S.infinity) {
                throw std::runtime_error(
                    "Invalid shared point"
                );
            }

            // A4: Z = x2 || y2
            Bytes Z = encodePoint(S);

            // A5: KDF 生成与明文等长的掩码
            Bytes t = SM3_KDF::derive(
                Z, M.size()
            );

            // 掩码全零，需要重新生成 k
            if (allZero(t)) {
                continue;
            }

            // A6: C2 = M XOR t
            Bytes C2 = xorBytes(M, t);

            // A7: C3 = SM3(x2 || M || y2)
            Digest C3 = makeC3(S, M);

            return Ciphertext{
                C1,
                C3,
                std::move(C2)
            };
        }
    }

    // SM2 私钥解密
    std::optional<Bytes> decrypt(
        const Ciphertext& C,
        const BigInt& d
    ) const {

        // 验证私钥
        if (!validScalar(d)) {
            return std::nullopt;
        }

        if (C.C2.empty()) {
            return std::nullopt;
        }

        // B1: 验证 C1
        if (!validatePublicPoint(C.C1)) {
            return std::nullopt;
        }

        // B2: S = dC1
        Point S = mul(d, C.C1);

        if (S.infinity) {
            return std::nullopt;
        }

        // B3: Z = x2 || y2
        Bytes Z = encodePoint(S);

        // B4: 重新生成掩码
        Bytes t = SM3_KDF::derive(
            Z, C.C2.size()
        );

        if (allZero(t)) {
            return std::nullopt;
        }

        // B5: 恢复候选明文
        Bytes M = xorBytes(C.C2, t);

        // B6: 重新计算杂凑校验值
        Digest u = makeC3(S, M);

        // 完整性验证
        if (!equalDigest(u, C.C3)) {
            return std::nullopt;
        }

        return M;
    }

    // ==============================
    // 8. 密文序列化与反序列化
    // ==============================

    // 原始密文格式：
    // 04 || x1 || y1 || C3 || C2
    Bytes serialize(
        const Ciphertext& C
    ) const {
        if (C.C2.empty()) {
            throw std::invalid_argument(
                "Empty C2"
            );
        }

        Bytes result{0x04};

        Bytes point = encodePoint(C.C1);

        result.insert(
            result.end(),
            point.begin(), point.end()
        );

        result.insert(
            result.end(),
            C.C3.begin(), C.C3.end()
        );

        result.insert(
            result.end(),
            C.C2.begin(), C.C2.end()
        );

        return result;
    }

    // 从二进制密文恢复 Ciphertext
    Ciphertext deserialize(
        const Bytes& data
    ) const {
        // 65 字节 C1 + 32 字节 C3
        // 至少还需要 1 字节 C2
        if (data.size() < 98 ||
            data[0] != 0x04) {

            throw std::invalid_argument(
                "Invalid SM2 ciphertext"
            );
        }

        Bytes point(
            data.begin() + 1,
            data.begin() + 65
        );

        Point C1 = decodePoint(point);

        Digest C3{};

        std::copy(
            data.begin() + 65,
            data.begin() + 97,
            C3.begin()
        );

        Bytes C2(
            data.begin() + 97,
            data.end()
        );

        return Ciphertext{
            C1,
            C3,
            std::move(C2)
        };
    }
};

#endif