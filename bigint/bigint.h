
#ifndef CRYPTO_BIGINT_H
#define CRYPTO_BIGINT_H

#include <cstdint>
#include <cstddef>
#include <vector>
#include <string>
#include <algorithm>
#include <stdexcept>
#include <utility>

namespace crypto {

class BigInt {
public:
    using word = std::uint32_t;
    using dword = std::uint64_t;

private:
    // 低位字在前，高位字在后
    std::vector<word> limbs_;

    // 符号位
    bool negative_ = false;

    // =================================
    // 1. 基础工具函数
    // =================================

    // 删除最高位多余的零
    void normalize() {
        while (!limbs_.empty() &&
               limbs_.back() == 0) {
            limbs_.pop_back();
        }

        // 不允许出现负零
        if (limbs_.empty()) {
            negative_ = false;
        }
    }

    // 比较两个整数的绝对值
    // a > b : 1
    // a = b : 0
    // a < b : -1
    static int cmpAbs(
        const BigInt& a,
        const BigInt& b
    ) {
        if (a.limbs_.size() != b.limbs_.size()) {
            return a.limbs_.size() >
                   b.limbs_.size() ? 1 : -1;
        }

        for (std::size_t i = a.limbs_.size();
             i > 0; --i) {

            word x = a.limbs_[i - 1];
            word y = b.limbs_[i - 1];

            if (x != y) {
                return x > y ? 1 : -1;
            }
        }

        return 0;
    }

    // 计算 |a| + |b|
    static BigInt addAbs(
        const BigInt& a,
        const BigInt& b
    ) {
        BigInt result;

        std::size_t n = std::max(
            a.limbs_.size(),
            b.limbs_.size()
        );

        result.limbs_.resize(n, 0);

        dword carry = 0;

        for (std::size_t i = 0; i < n; i++) {
            dword x = i < a.limbs_.size()
                    ? a.limbs_[i] : 0;

            dword y = i < b.limbs_.size()
                    ? b.limbs_[i] : 0;

            dword sum = x + y + carry;

            result.limbs_[i] = word(sum);

            carry = sum >> 32;
        }

        if (carry != 0) {
            result.limbs_.push_back(word(carry));
        }

        return result;
    }

    // 计算自身绝对值减去 b 的绝对值
    // 前置条件：|this| >= |b|
    void subAbsInPlace(const BigInt& b) {
        dword borrow = 0;

        for (std::size_t i = 0;
             i < limbs_.size(); i++) {

            dword x = limbs_[i];

            dword y = i < b.limbs_.size()
                    ? b.limbs_[i] : 0;

            dword sub = y + borrow;

            limbs_[i] = word(x - sub);

            borrow = x < sub ? 1 : 0;
        }

        normalize();
    }

    // 计算 |a| - |b|
    // 前置条件：|a| >= |b|
    static BigInt subAbs(
        const BigInt& a,
        const BigInt& b
    ) {
        BigInt result = a;

        result.negative_ = false;

        result.subAbsInPlace(b);

        return result;
    }

    // 计算绝对值的二进制位数
    std::size_t bitLength() const {
        if (limbs_.empty()) {
            return 0;
        }

        std::size_t bits =
            (limbs_.size() - 1) * 32;

        word high = limbs_.back();

        while (high != 0) {
            high >>= 1;
            bits++;
        }

        return bits;
    }

    // 自身绝对值乘一个小整数，再加一个小整数
    // 用于字符串解析
    void mulSmallAdd(word m, word a) {
        dword carry = a;

        for (std::size_t i = 0;
             i < limbs_.size(); i++) {

            dword cur =
                dword(limbs_[i]) * m + carry;

            limbs_[i] = word(cur);

            carry = cur >> 32;
        }

        if (carry != 0) {
            limbs_.push_back(word(carry));
        }

        normalize();
    }

    // 自身绝对值除以一个 32 bit 整数
    // 自身变成商，函数返回余数
    word divSmall(word divisor) {
        if (divisor == 0) {
            throw std::domain_error(
                "Division by zero"
            );
        }

        dword rem = 0;

        for (std::size_t i = limbs_.size();
             i > 0; --i) {

            dword cur =
                (rem << 32) | limbs_[i - 1];

            limbs_[i - 1] = word(cur / divisor);

            rem = cur % divisor;
        }

        normalize();

        return word(rem);
    }

    // =================================
    // 2. 除法与取模的共同实现
    // =================================

    static std::pair<BigInt, BigInt> divmod(
        const BigInt& a,
        const BigInt& b,
        bool needQuotient = true
    ) {
        if (b.isZero()) {
            throw std::domain_error("Division by zero");
        }

        if (cmpAbs(a, b) < 0) {
            return {BigInt(0), a};
        }

        constexpr dword BASE = dword(1) << 32;

        BigInt q;
        BigInt r = a;
        BigInt divisor = b;

        r.negative_ = false;
        divisor.negative_ = false;

        // =================================
        // 1. 单字除数：使用快速除法
        // =================================

        if (divisor.limbs_.size() == 1) {

            word rem = r.divSmall(divisor.limbs_[0]);

            if (needQuotient) {
                q = std::move(r);
            }

            r = BigInt(std::int64_t(rem));

        } else {

            // =================================
            // 2. 多字除数：Knuth Algorithm D
            // =================================

            std::size_t n = divisor.limbs_.size();
            std::size_t m = r.limbs_.size() - n;

            // D1: 归一化
            // 让除数最高字的最高比特为 1

            unsigned int shift = 0;
            word high = divisor.limbs_.back();

            while ((high & 0x80000000u) == 0) {
                high <<= 1;
                shift++;
            }

            divisor <<= shift;
            r <<= shift;

            // 被除数预留一个最高字
            r.limbs_.resize(n + m + 1, 0);

            if (needQuotient) {
                q.limbs_.assign(m + 1, 0);
            }

            auto& u = r.limbs_;
            const auto& v = divisor.limbs_;

            // 从最高商字开始计算
            for (std::size_t j = m + 1; j-- > 0;) {

                // D3: 估算商
                // 拼接被除数最高两个字

                dword numerator =
                    (dword(u[j + n]) << 32) |
                    u[j + n - 1];

                dword qhat = numerator / v[n - 1];
                dword rhat = numerator % v[n - 1];

                // 商不能超过一个 32 bit 字
                if (qhat >= BASE) {
                    qhat = BASE - 1;

                    rhat =
                        numerator - qhat * v[n - 1];
                }

                // 根据除数次高字修正商
                while (
                    rhat < BASE &&
                    qhat * v[n - 2] >
                    (rhat << 32) + u[j + n - 2]
                ) {
                    qhat--;
                    rhat += v[n - 1];
                }

                // D4: 乘减运算
                // u -= qhat * v * BASE^j

                dword carry = 0;
                dword borrow = 0;

                for (std::size_t i = 0; i < n; i++) {

                    dword product =
                        qhat * v[i] + carry;

                    carry = product >> 32;

                    dword sub =
                        dword(word(product)) + borrow;

                    dword old = u[j + i];

                    u[j + i] = word(old - sub);

                    borrow = old < sub ? 1 : 0;
                }

                // 处理最高字
                dword sub = carry + borrow;
                dword old = u[j + n];

                u[j + n] = word(old - sub);

                // D5、D6:
                // 如果减过头，商减 1，除数加回去

                if (old < sub) {

                    qhat--;

                    dword c = 0;

                    for (std::size_t i = 0; i < n; i++) {

                        dword sum =
                            dword(u[j + i]) + v[i] + c;

                        u[j + i] = word(sum);

                        c = sum >> 32;
                    }

                    u[j + n] =
                        word(dword(u[j + n]) + c);
                }

                // 保存当前商字
                if (needQuotient) {
                    q.limbs_[j] = word(qhat);
                }
            }

            // D8: 恢复余数
            r.limbs_.resize(n);
            r.normalize();

            // 撤销之前的归一化移位
            r >>= shift;
        }

        // 恢复符号
        q.negative_ = a.negative_ != b.negative_;
        r.negative_ = a.negative_;

        q.normalize();
        r.normalize();

        return {
            std::move(q),
            std::move(r)
        };
    }


public:

    // =================================
    // 3. 构造函数
    // =================================

    // 支持普通有符号整数
    // 不加 explicit，便于与 int 混合运算
    BigInt(std::int64_t value = 0) {

        negative_ = value < 0;

        // 避免 INT64_MIN 直接取负导致溢出
        dword magnitude =
            value < 0
            ? dword(-(value + 1)) + 1
            : dword(value);

        while (magnitude != 0) {
            limbs_.push_back(word(magnitude));

            magnitude >>= 32;
        }

        normalize();
    }

    // 支持十进制和 0x 开头的十六进制字符串
    explicit BigInt(const std::string& text) {

        if (text.empty()) {
            throw std::invalid_argument(
                "Empty integer string"
            );
        }

        std::size_t pos = 0;
        bool neg = false;

        if (text[pos] == '-' ||
            text[pos] == '+') {

            neg = text[pos] == '-';
            pos++;
        }

        word base = 10;

        if (text.size() - pos >= 2 &&
            text[pos] == '0' &&
            (text[pos + 1] == 'x' ||
             text[pos + 1] == 'X')) {

            base = 16;
            pos += 2;
        }

        if (pos == text.size()) {
            throw std::invalid_argument(
                "Invalid integer string"
            );
        }

        for (; pos < text.size(); pos++) {

            char c = text[pos];
            word digit;

            if (c >= '0' && c <= '9') {
                digit = word(c - '0');

            } else if (c >= 'a' && c <= 'f') {
                digit = word(c - 'a' + 10);

            } else if (c >= 'A' && c <= 'F') {
                digit = word(c - 'A' + 10);

            } else {
                throw std::invalid_argument(
                    "Invalid integer digit"
                );
            }

            if (digit >= base) {
                throw std::invalid_argument(
                    "Digit out of range"
                );
            }

            // result = result * base + digit
            mulSmallAdd(base, digit);
        }

        negative_ = neg;

        normalize();
    }

    // =================================
    // 4. 常用状态判断
    // =================================

    bool isZero() const {
        return limbs_.empty();
    }

    bool isNegative() const {
        return negative_;
    }

    // 判断整数是否为奇数
    bool isOdd() const {
        return !limbs_.empty() &&
               (limbs_[0] & 1);
    }

    // 获取绝对值的最低 8 bit
    std::uint8_t lowByte() const {
        if (limbs_.empty()) {
            return 0;
        }

        return std::uint8_t(
            limbs_[0] & 0xff
        );
    }

    // =================================
    // 5. 比较运算符
    // =================================

    friend bool operator==(
        const BigInt& a,
        const BigInt& b
    ) {
        return a.negative_ == b.negative_ &&
               a.limbs_ == b.limbs_;
    }

    friend bool operator!=(
        const BigInt& a,
        const BigInt& b
    ) {
        return !(a == b);
    }

    friend bool operator<(
        const BigInt& a,
        const BigInt& b
    ) {
        if (a.negative_ != b.negative_) {
            return a.negative_;
        }

        int cmp = cmpAbs(a, b);

        // 两个负数比较时，绝对值越大反而越小
        return a.negative_
            ? cmp > 0
            : cmp < 0;
    }

    friend bool operator>(
        const BigInt& a,
        const BigInt& b
    ) {
        return b < a;
    }

    friend bool operator<=(
        const BigInt& a,
        const BigInt& b
    ) {
        return !(b < a);
    }

    friend bool operator>=(
        const BigInt& a,
        const BigInt& b
    ) {
        return !(a < b);
    }

    // =================================
    // 6. 加减法
    // =================================

    // 一元负号
    BigInt operator-() const {
        BigInt result = *this;

        if (!result.isZero()) {
            result.negative_ =
                !result.negative_;
        }

        return result;
    }

    // 加法
    friend BigInt operator+(
        const BigInt& a,
        const BigInt& b
    ) {
        BigInt result;

        // 符号相同：绝对值相加
        if (a.negative_ == b.negative_) {

            result = addAbs(a, b);

            result.negative_ = a.negative_;

        } else {

            // 符号不同：绝对值相减
            int cmp = cmpAbs(a, b);

            if (cmp == 0) {
                return BigInt(0);
            }

            if (cmp > 0) {
                result = subAbs(a, b);
                result.negative_ = a.negative_;

            } else {
                result = subAbs(b, a);
                result.negative_ = b.negative_;
            }
        }

        result.normalize();

        return result;
    }

    // 减法：a - b = a + (-b)
    friend BigInt operator-(
        const BigInt& a,
        const BigInt& b
    ) {
        return a + (-b);
    }

    // =================================
    // 7. 乘法
    // =================================

    friend BigInt operator*(
        const BigInt& a,
        const BigInt& b
    ) {
        if (a.isZero() || b.isZero()) {
            return BigInt(0);
        }

        BigInt result;

        result.limbs_.resize(
            a.limbs_.size() +
            b.limbs_.size(),
            0
        );

        for (std::size_t i = 0;
             i < a.limbs_.size(); i++) {

            dword carry = 0;

            for (std::size_t j = 0;
                 j < b.limbs_.size(); j++) {

                dword cur =
                    dword(a.limbs_[i]) *
                    b.limbs_[j]
                    + result.limbs_[i + j]
                    + carry;

                result.limbs_[i + j] =
                    word(cur);

                carry = cur >> 32;
            }

            result.limbs_[
                i + b.limbs_.size()
            ] = word(carry);
        }

        result.negative_ =
            a.negative_ != b.negative_;

        result.normalize();

        return result;
    }

    // =================================
    // 8. 除法、取模
    // =================================

    friend BigInt operator/(
        const BigInt& a,
        const BigInt& b
    ) {
        return divmod(a, b).first;
    }

    friend BigInt operator%(
        const BigInt& a,
        const BigInt& b
    ) {
        return divmod(a, b, false).second;
    }

    // =================================
    // 9. 复合赋值运算符
    // =================================

    BigInt& operator+=(const BigInt& b) {
        *this = *this + b;
        return *this;
    }

    BigInt& operator-=(const BigInt& b) {
        *this = *this - b;
        return *this;
    }

    BigInt& operator*=(const BigInt& b) {
        *this = *this * b;
        return *this;
    }

    BigInt& operator/=(const BigInt& b) {
        *this = *this / b;
        return *this;
    }

    BigInt& operator%=(const BigInt& b) {
        *this = *this % b;
        return *this;
    }

    // =================================
    // 10. 左移、右移
    // =================================

    BigInt& operator<<=(std::size_t n) {

        if (isZero() || n == 0) {
            return *this;
        }

        std::size_t words = n / 32;
        unsigned int bits = n % 32;

        if (limbs_.size() == limbs_.max_size() ||
            words > limbs_.max_size()
                    - limbs_.size() - 1) {
            throw std::length_error(
                "BigInt shift too large"
            );
        }

        std::vector<word> result(
            limbs_.size() + words + 1,
            0
        );

        dword carry = 0;

        for (std::size_t i = 0;
             i < limbs_.size(); i++) {

            dword cur =
                (dword(limbs_[i]) << bits)
                | carry;

            result[i + words] = word(cur);

            carry = cur >> 32;
        }

        result[limbs_.size() + words] =
            word(carry);

        limbs_ = std::move(result);

        normalize();

        return *this;
    }

    // 对绝对值右移，保留符号
    // 对负数相当于除以 2^n 后向零截断
    BigInt& operator>>=(std::size_t n) {

        if (isZero() || n == 0) {
            return *this;
        }

        std::size_t words = n / 32;
        unsigned int bits = n % 32;

        if (words >= limbs_.size()) {
            limbs_.clear();
            negative_ = false;

            return *this;
        }

        std::size_t oldSize = limbs_.size();
        std::size_t newSize = oldSize - words;

        for (std::size_t i = 0;
             i < newSize; i++) {

            dword cur = limbs_[i + words];

            if (bits != 0 &&
                i + words + 1 < oldSize) {

                cur |=
                    dword(limbs_[i + words + 1])
                    << 32;
            }

            limbs_[i] = word(cur >> bits);
        }

        limbs_.resize(newSize);

        normalize();

        return *this;
    }

    friend BigInt operator<<(
        BigInt a,
        std::size_t n
    ) {
        a <<= n;
        return a;
    }

    friend BigInt operator>>(
        BigInt a,
        std::size_t n
    ) {
        a >>= n;
        return a;
    }

    // =================================
    // 11. 字符串输出
    // =================================

    // 转换为十进制字符串
    std::string toString() const {

        if (isZero()) {
            return "0";
        }

        BigInt tmp = *this;
        tmp.negative_ = false;

        std::string result;

        while (!tmp.isZero()) {
            word rem = tmp.divSmall(10);

            result.push_back(
                char('0' + rem)
            );
        }

        if (negative_) {
            result.push_back('-');
        }

        std::reverse(
            result.begin(),
            result.end()
        );

        return result;
    }

    // 转换为十六进制字符串，不带 0x 前缀
    std::string toHex() const {

        if (isZero()) {
            return "0";
        }

        const char* digits =
            "0123456789abcdef";

        std::string result;

        bool started = false;

        if (negative_) {
            result.push_back('-');
        }

        for (std::size_t i = limbs_.size();
             i > 0; --i) {

            word x = limbs_[i - 1];

            for (int j = 28; j >= 0; j -= 4) {

                word digit = (x >> j) & 0x0f;

                if (digit != 0 || started) {
                    result.push_back(
                        digits[digit]
                    );

                    started = true;
                }
            }
        }

        return result;
    }
    
    // 同时计算商和余数
    static std::pair<BigInt, BigInt> divRem(
        const BigInt& a,
        const BigInt& b
    ) {
        return divmod(a, b, true);
    }
};

} // namespace crypto

#endif
