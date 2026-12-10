"""
Modul edukatif matematika Elliptic Curve Cryptography (ECC) di atas medan prima F_p.

PERINGATAN KEAMANAN:
Modul ini HANYA digunakan untuk visualisasi dan penjelasan mekanisme titik kurva
eliptik (penjumlahan titik, penggandaan titik, perkalian skalar Double-and-Add,
dan simulasi ECDH pada medan prima kecil).
Seluruh operasi kriptografi produksi (enkripsi, pertukaran kunci, tanda tangan)
pada CurveSeal menggunakan library `cryptography` (OpenSSL constant-time).

Konsep Matematis yang Dijelaskan:
1. Kurva Eliptik atas F_p:
      E(F_p) = {(x, y) ∈ F_p × F_p | y² ≡ x³ + a*x + b (mod p)} ∪ {O}
   dengan syarat non-singular: 4a³ + 27b² ≢ 0 (mod p).
   O adalah Point at Infinity (elemen identitas grup aditif).

2. Penjumlahan Titik (P + Q) & Penggandaan Titik (2P):
   - Jika P ≠ Q (x1 ≠ x2):
       λ = (y2 - y1) * (x2 - x1)^(-1) mod p
   - Jika P = Q (y1 ≠ 0):
       λ = (3 * x1² + a) * (2 * y1)^(-1) mod p
   - Titik hasil R = (x3, y3):
       x3 = (λ² - x1 - x2) mod p
       y3 = (λ * (x1 - x3) - y1) mod p

3. Perkalian Skalar (Q = d * G) dengan algoritma Double-and-Add:
   - Mudah dihitung dalam O(log d) operasi titik.
   - Sebaliknya, menemukan d dari (G, Q) adalah Elliptic Curve Discrete Logarithm
     Problem (ECDLP). Algoritma generik terbaik (Pollard's rho) membutuhkan
     O(sqrt(n)) ≈ 2^128 operasi untuk kurva 256-bit — jauh lebih sulit per bit
     dibanding faktorisasi RSA (GNFS bersifat sub-eksponensial).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class CurvePoint:
    """Representasi titik pada kurva eliptik atas F_p. None menandakan Point at Infinity (O)."""

    x: int | None
    y: int | None

    @property
    def is_infinity(self) -> bool:
        return self.x is None or self.y is None

    def to_dict(self) -> dict[str, Any]:
        if self.is_infinity:
            return {"x": None, "y": None, "label": "O (Infinity)"}
        return {"x": self.x, "y": self.y, "label": f"({self.x}, {self.y})"}


POINT_AT_INFINITY = CurvePoint(None, None)


class EllipticCurveFp:
    """Implementasi edukatif grup aditif kurva eliptik E(F_p): y² ≡ x³ + ax + b (mod p)."""

    def __init__(self, p: int, a: int, b: int) -> None:
        if p < 5 or not self._is_prime(p):
            raise ValueError("Modulus p harus bilangan prima >= 5.")
        discriminant = (4 * pow(a, 3, p) + 27 * pow(b, 2, p)) % p
        if discriminant == 0:
            raise ValueError(
                "Kurva singular (4a³ + 27b² ≡ 0 mod p); tidak valid untuk kriptografi."
            )
        self.p = p
        self.a = a % p
        self.b = b % p

    @staticmethod
    def _is_prime(n: int) -> bool:
        if n < 2:
            return False
        if n in (2, 3):
            return True
        if n % 2 == 0:
            return False
        d = 3
        while d * d <= n:
            if n % d == 0:
                return False
            d += 2
        return True

    def is_on_curve(self, point: CurvePoint) -> bool:
        """Memvalidasi apakah titik P berada pada kurva y² ≡ x³ + ax + b (mod p)."""
        if point.is_infinity:
            return True
        assert point.x is not None and point.y is not None
        lhs = (point.y * point.y) % self.p
        rhs = (pow(point.x, 3, self.p) + self.a * point.x + self.b) % self.p
        return lhs == rhs

    def negate(self, point: CurvePoint) -> CurvePoint:
        """Menghitung invers aditif -P = (x, -y mod p)."""
        if point.is_infinity:
            return POINT_AT_INFINITY
        assert point.x is not None and point.y is not None
        return CurvePoint(point.x, (-point.y) % self.p)

    def add(self, p1: CurvePoint, p2: CurvePoint) -> tuple[CurvePoint, dict[str, Any]]:
        """Menjumlahkan dua titik P1 + P2 dan mengembalikan detail matematisnya."""
        if not self.is_on_curve(p1) or not self.is_on_curve(p2):
            raise ValueError("Kedua titik harus berada pada kurva E(F_p).")

        if p1.is_infinity:
            return p2, {"operation": "IDENTITY", "slope": None, "formula": "O + Q = Q"}
        if p2.is_infinity:
            return p1, {"operation": "IDENTITY", "slope": None, "formula": "P + O = P"}

        assert p1.x is not None and p1.y is not None
        assert p2.x is not None and p2.y is not None

        # Kasus P + (-P) = O
        if p1.x == p2.x and (p1.y + p2.y) % self.p == 0:
            return POINT_AT_INFINITY, {
                "operation": "INVERSE",
                "slope": None,
                "formula": "P + (-P) = O (Point at Infinity)",
            }

        if p1 == p2:
            # Point Doubling: λ = (3*x1² + a) * (2*y1)^(-1) mod p
            numerator = (3 * p1.x * p1.x + self.a) % self.p
            denominator = (2 * p1.y) % self.p
            lam = (numerator * pow(denominator, -1, self.p)) % self.p
            op = "DOUBLE"
            formula = f"λ = (3·{p1.x}² + {self.a}) · (2·{p1.y})⁻¹ mod {self.p} = {lam}"
        else:
            # Point Addition: λ = (y2 - y1) * (x2 - x1)^(-1) mod p
            numerator = (p2.y - p1.y) % self.p
            denominator = (p2.x - p1.x) % self.p
            lam = (numerator * pow(denominator, -1, self.p)) % self.p
            op = "ADD"
            formula = f"λ = ({p2.y} - {p1.y}) · ({p2.x} - {p1.x})⁻¹ mod {self.p} = {lam}"

        x3 = (lam * lam - p1.x - p2.x) % self.p
        y3 = (lam * (p1.x - x3) - p1.y) % self.p
        result = CurvePoint(x3, y3)
        return result, {"operation": op, "slope": lam, "formula": formula}

    def scalar_multiply(
        self, k: int, generator: CurvePoint
    ) -> tuple[CurvePoint, list[dict[str, Any]]]:
        """
        Menghitung Q = k · G menggunakan algoritma Double-and-Add (binary method)
        dan mencatat setiap langkah agar mudah divisualisasikan pada antarmuka edukasi.
        """
        if k < 0:
            raise ValueError("Skalar k harus >= 0.")
        if not self.is_on_curve(generator):
            raise ValueError("Titik generator G tidak berada pada kurva.")
        if k == 0 or generator.is_infinity:
            return POINT_AT_INFINITY, []

        result = POINT_AT_INFINITY
        addend = generator
        trace: list[dict[str, Any]] = []

        bits = bin(k)[2:]
        # Proses MSB-to-LSB agar sangat intuitif dijelaskan: Double setiap bit, Add jika bit == 1
        for idx, bit in enumerate(bits):
            step_info: dict[str, Any] = {
                "step": idx + 1,
                "bit": int(bit),
                "before": result.to_dict(),
                "actions": [],
            }
            if not result.is_infinity:
                doubled, meta = self.add(result, result)
                step_info["actions"].append(
                    {
                        "type": "DOUBLE",
                        "result": doubled.to_dict(),
                        "formula": meta["formula"],
                    }
                )
                result = doubled

            if bit == "1":
                added, meta = self.add(result, addend)
                step_info["actions"].append(
                    {
                        "type": "ADD",
                        "result": added.to_dict(),
                        "formula": meta["formula"],
                    }
                )
                result = added

            step_info["after"] = result.to_dict()
            trace.append(step_info)

        return result, trace

    def enumerate_points(self) -> list[dict[str, int]]:
        """Mendaftar seluruh titik afine pada E(F_p) (untuk p kecil, mis. p <= 199)."""
        if self.p > 251:
            raise ValueError("Enumerasi titik hanya diizinkan untuk p <= 251.")
        points: list[dict[str, int]] = []
        for x in range(self.p):
            rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
            for y in range(self.p):
                if (y * y) % self.p == rhs:
                    points.append({"x": x, "y": y})
        return points

    def point_order(self, generator: CurvePoint) -> int:
        """Menghitung orde subgrup titik generator G (terkecil n > 0 sehingga n·G = O)."""
        current = generator
        order = 1
        while not current.is_infinity:
            current, _ = self.add(current, generator)
            order += 1
            if order > self.p * 2 + 10:
                break
        return order


def run_toy_ecdh_demo(
    p: int = 97,
    a: int = 2,
    b: int = 3,
    gx: int = 0,
    gy: int = 10,
    alice_private: int = 17,
    bob_private: int = 29,
) -> dict[str, Any]:
    """
    Menjalankan simulasi edukatif pertukaran kunci ECDH pada kurva prima kecil
    E(F_p): y² ≡ x³ + a*x + b (mod p) untuk memperlihatkan sifat komutatif:
        S_Alice = d_A · (d_B · G) = d_B · (d_A · G) = S_Bob
    """
    curve = EllipticCurveFp(p=p, a=a, b=b)
    generator = CurvePoint(gx, gy)
    if not curve.is_on_curve(generator):
        raise ValueError(
            f"Titik generator ({gx}, {gy}) tidak berada pada y² ≡ x³ + {a}x + {b} (mod {p})."
        )

    order = curve.point_order(generator)
    if not (1 <= alice_private < order) or not (1 <= bob_private < order):
        raise ValueError(
            f"Skalar privat Alice dan Bob harus berada pada rentang [1, {order - 1}] (orde G = {order})."
        )

    alice_pub, alice_trace = curve.scalar_multiply(alice_private, generator)
    bob_pub, bob_trace = curve.scalar_multiply(bob_private, generator)

    shared_alice, shared_alice_trace = curve.scalar_multiply(alice_private, bob_pub)
    shared_bob, _ = curve.scalar_multiply(bob_private, alice_pub)

    # Buat urutan kelipatan 1G, 2G, ..., kG untuk visualisasi lompatan titik di canvas
    subgroup_points: list[dict[str, Any]] = []
    cur = generator
    max_preview = min(order - 1, 40)
    for k in range(1, max_preview + 1):
        subgroup_points.append({"k": k, "x": cur.x, "y": cur.y})
        cur, _ = curve.add(cur, generator)

    return {
        "curve": {
            "p": p,
            "a": a,
            "b": b,
            "equation": f"y² ≡ x³ + {a}x + {b} (mod {p})",
            "total_affine_points": len(curve.enumerate_points()),
            "group_order_with_infinity": len(curve.enumerate_points()) + 1,
            "generator": generator.to_dict(),
            "generator_order": order,
        },
        "all_points": curve.enumerate_points(),
        "subgroup_preview": subgroup_points,
        "alice": {
            "private_scalar": alice_private,
            "private_binary": bin(alice_private)[2:],
            "public_point": alice_pub.to_dict(),
            "scalar_mul_steps": alice_trace,
        },
        "bob": {
            "private_scalar": bob_private,
            "private_binary": bin(bob_private)[2:],
            "public_point": bob_pub.to_dict(),
            "scalar_mul_steps": bob_trace,
        },
        "shared_secret": {
            "alice_computed": shared_alice.to_dict(),
            "bob_computed": shared_bob.to_dict(),
            "matches": shared_alice == shared_bob,
            "alice_shared_steps": shared_alice_trace,
            "explanation": (
                f"Alice menghitung {alice_private}·Q_B = {alice_private}·({bob_private}·G) = {shared_alice.to_dict()['label']}. "
                f"Bob menghitung {bob_private}·Q_A = {bob_private}·({alice_private}·G) = {shared_bob.to_dict()['label']}. "
                f"Penyadapan hanya melihat G, Q_A, dan Q_B; menemukan d_A atau d_B adalah masalah ECDLP."
            ),
        },
    }
