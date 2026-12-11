
#include "sm2.h"

#include <iostream>
#include <chrono>
#include <cassert>
#include <iomanip>

using namespace std;

using BigInt = SM2::BigInt;
using Point = SM2::Point;

// 原来的仿射坐标倍加算法
Point mulAffine(
    const SM2& sm2,
    BigInt k,
    Point P
) {
    if (k < 0) {
        k = -k;
        P = sm2.negate(P);
    }

    Point result{};

    while (k != 0) {
        if (k.isOdd()) {
            result = sm2.add(result, P);
        }

        k >>= 1;

        if (k != 0) {
            P = sm2.doublePoint(P);
        }
    }

    return result;
}

int main() {
    SM2 sm2;

    Point G = sm2.getG();
    BigInt n = sm2.getN();

    // Test 1: 边界情况
    assert(sm2.mulG(0).infinity);
    assert(sm2.mulG(1) == G);
    assert(sm2.mulG(2) == sm2.doublePoint(G));
    assert(sm2.mulG(-1) == sm2.negate(G));

    assert(sm2.mulG(n).infinity);
    assert(sm2.mulG(n + 1) == G);
    assert(sm2.mulG(n - 1) == sm2.negate(G));

    assert(sm2.mul(123, Point{}).infinity);

    cout << "Test 1 (Edge cases): PASS\n";

    // Test 2: 小标量交叉验证
    for (int k = 0; k <= 32; k++) {
        assert(
            sm2.mulG(k) ==
            mulAffine(sm2, k, G)
        );
    }

    cout << "Test 2 (Small scalars): PASS\n";

    // Test 3: 随机标量、随机曲线点
    for (int i = 0; i < 20; i++) {

        BigInt k = sm2.randomScalar();

        Point P = sm2.mulG(sm2.randomScalar());

        Point affine = mulAffine(sm2, k, P);

        Point jacobian = sm2.mul(k, P);

        assert(affine == jacobian);

        assert(sm2.isOnCurve(jacobian));
    }

    cout << "Test 3 (Random comparisons): PASS\n";

    // Test 4: 性能测试
    // 两种算法使用相同的输入
    constexpr int rounds = 30;

    double affineTime = 0;
    double jacobianTime = 0;

    for (int i = 0; i < rounds; i++) {

        BigInt k = sm2.randomScalar();

        auto start = chrono::steady_clock::now();

        Point A = mulAffine(sm2, k, G);

        auto middle = chrono::steady_clock::now();

        Point B = sm2.mul(k, G);

        auto end = chrono::steady_clock::now();

        assert(A == B);

        affineTime +=
            chrono::duration<double, milli>(
                middle - start
            ).count();

        jacobianTime +=
            chrono::duration<double, milli>(
                end - middle
            ).count();
    }

    affineTime /= rounds;
    jacobianTime /= rounds;

    cout << fixed << setprecision(3);

    cout << "\n========== Benchmark ==========\n";

    cout << "Affine average:   "
         << affineTime << " ms\n";

    cout << "Jacobian average: "
         << jacobianTime << " ms\n";

    cout << "Speedup: "
         << affineTime / jacobianTime
         << "x\n";

    cout << "\nAll Jacobian tests passed!\n";

    return 0;
}