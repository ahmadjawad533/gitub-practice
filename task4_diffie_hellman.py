"""
Lab Assignment 3, Task 4
Diffie-Hellman Key Exchange, validation, session key, and discrete-log attacks.
"""
import hashlib
import secrets
import math

def power_mod(base, exp, mod):
    """Square-and-multiply, implemented without three-argument pow()."""
    if mod <= 0 or exp < 0:
        raise ValueError("Invalid modulus or exponent")
    result = 1
    base %= mod
    while exp:
        if exp & 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp >>= 1
    return result % mod

def is_prime(n):
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    divisor = 3
    while divisor * divisor <= n:
        if n % divisor == 0:
            return False
        divisor += 2
    return True

def prime_factors(n):
    factors = set()
    divisor = 2
    while divisor * divisor <= n:
        if n % divisor == 0:
            factors.add(divisor)
            while n % divisor == 0:
                n //= divisor
        divisor += 1
    if n > 1:
        factors.add(n)
    return factors

def is_primitive_root(g, p):
    if not is_prime(p) or not (1 < g < p):
        return False
    order = p - 1
    return all(power_mod(g, order // factor, p) != 1
               for factor in prime_factors(order))

def brute_force_discrete_log(g, target, p):
    value = 1
    iterations = 0
    for exponent in range(0, p - 1):
        iterations += 1
        if value == target:
            return exponent, iterations
        value = (value * g) % p
    raise ValueError("No discrete logarithm found")

def extended_gcd(a, b):
    if b == 0:
        return a, 1, 0
    common, x1, y1 = extended_gcd(b, a % b)
    return common, y1, x1 - (a // b) * y1

def mod_inverse(a, modulus):
    common, x, _ = extended_gcd(a, modulus)
    if common != 1:
        raise ValueError("Modular inverse does not exist")
    return x % modulus

def baby_step_giant_step(g, target, p, m=22):
    """Solve g^x = target (mod p), returning x and operation count."""
    if m <= 0:
        raise ValueError("m must be positive")
    baby = {}
    value = 1
    steps = 0
    for j in range(m):
        baby[value] = j
        value = (value * g) % p
        steps += 1

    # Search target * (g^(-m))^i. Since g is non-zero modulo prime p,
    # its inverse exists.
    factor = mod_inverse(power_mod(g, m, p), p)
    gamma = target % p
    for i in range((p - 1 + m - 1) // m + 1):
        steps += 1
        if gamma in baby:
            return i * m + baby[gamma], steps
        gamma = (gamma * factor) % p
    raise ValueError("No discrete logarithm found")

def main():
    print("PART (a): POWER_MOD VERIFICATION")
    cases = [(2, 10, 17), (3, 7, 19), (5, 0, 13),
             (7, 2026, 100), (123, 45, 467)]
    for base, exp, mod in cases:
        own = power_mod(base, exp, mod)
        print(f"{base}^{exp} mod {mod} = {own}, built-in pow = {pow(base, exp, mod)}")

    print("\nPART (b): PRIMITIVE ROOT")
    print("2 is primitive root of 467:", is_primitive_root(2, 467))
    print("4 is primitive root of 467:", is_primitive_root(4, 467))

    print("\nPART (c): FIXED DIFFIE-HELLMAN EXCHANGE")
    p, g, a, b = 467, 2, 153, 197
    A = power_mod(g, a, p)
    B = power_mod(g, b, p)
    secret_head = power_mod(B, a, p)
    secret_branch = power_mod(A, b, p)
    print(f"p={p}, g={g}, Head Office private a={a}, Branch private b={b}")
    print(f"Head Office public A={A}")
    print(f"Branch public B={B}")
    print(f"Head Office shared secret={secret_head}")
    print(f"Branch shared secret={secret_branch}")
    print("Shared secrets equal:", secret_head == secret_branch)

    print("\nPART (d): RANDOMIZED AND VALIDATED EXCHANGE")
    p2, g2 = 467, 2
    if not is_prime(p2):
        raise ValueError("p must be prime")
    if not is_primitive_root(g2, p2):
        raise ValueError("g must be a primitive root modulo p")
    a2 = secrets.randbelow(p2 - 2) + 1
    b2 = secrets.randbelow(p2 - 2) + 1
    A2, B2 = power_mod(g2, a2, p2), power_mod(g2, b2, p2)
    shared = power_mod(B2, a2, p2)
    shared_check = power_mod(A2, b2, p2)
    if not (1 <= a2 <= p2 - 2 and 1 <= b2 <= p2 - 2):
        raise ValueError("Private values out of range")
    if shared != shared_check:
        raise ValueError("Key exchange failed")
    session_key = hashlib.sha256(str(shared).encode("utf-8")).digest()[:16]
    print(f"Random private values: a={a2}, b={b2}")
    print(f"Public values: A={A2}, B={B2}")
    print(f"Shared secret: {shared}")
    print("128-bit session key (hex):", session_key.hex())

    print("\nPART (e): DISCRETE LOGARITHM ATTACK")
    target = 224
    recovered_brute, brute_steps = brute_force_discrete_log(2, target, 467)
    recovered_bsgs, bsgs_steps = baby_step_giant_step(2, target, 467, m=22)
    print(f"Target public value A={target}")
    print(f"Brute force recovered a={recovered_brute}, iterations={brute_steps}")
    print(f"Baby-step giant-step recovered a={recovered_bsgs}, table/search steps={bsgs_steps}")
    print("For a 2048-bit prime, the search space is enormous. Brute force takes exponential-in-bit-length work;")
    print("baby-step giant-step needs roughly square-root time and memory, which is still infeasible at this size.")

if __name__ == "__main__":
    main()
