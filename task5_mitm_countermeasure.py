"""
Lab Assignment 3, Task 5
Man-in-the-Middle attack against unauthenticated Diffie-Hellman and RSA signature defense.
"""
def power_mod(base, exp, mod):
    """Square-and-multiply modular exponentiation."""
    result = 1
    base %= mod
    while exp > 0:
        if exp % 2 == 1:
            result = (result * base) % mod
        base = (base * base) % mod
        exp //= 2
    return result % mod

class Party:
    def __init__(self, name, private_value, p, g):
        self.name = name
        self.private_value = private_value
        self.p = p
        self.g = g
        self.public_value = power_mod(g, private_value, p)

    def shared_secret(self, other_public):
        return power_mod(other_public, self.private_value, self.p)

class Malory:
    def __init__(self, c, d, p, g):
        self.c, self.d, self.p, self.g = c, d, p, g
        self.public_to_branch = power_mod(g, c, p)
        self.public_to_head = power_mod(g, d, p)

    def learn_head_secret(self, head_public):
        return power_mod(head_public, self.d, self.p)

    def learn_branch_secret(self, branch_public):
        return power_mod(branch_public, self.c, self.p)

def shift_encrypt(message, key):
    return [(ord(char) + key) % 256 for char in message]

def shift_decrypt(ciphertext, key):
    return ''.join(chr((value - key) % 256) for value in ciphertext)

def rsa_sign(message_value, n, d):
    return power_mod(message_value, d, n)

def rsa_verify(message_value, signature, n, e):
    return power_mod(signature, e, n) == message_value % n

def main():
    p, g = 467, 2
    head = Party("Head Office", 153, p, g)
    branch = Party("Branch", 197, p, g)
    attacker = Malory(89, 211, p, g)

    print("PART (a): MAN-IN-THE-MIDDLE ATTACK")
    print(f"Head Office private a={head.private_value}, public A={head.public_value}")
    print(f"Branch private b={branch.private_value}, public B={branch.public_value}")
    print(f"Malory private c={attacker.c}, d={attacker.d}")
    print(f"Malory sends g^c={attacker.public_to_branch} to Branch")
    print(f"Malory sends g^d={attacker.public_to_head} to Head Office")

    S1 = head.shared_secret(attacker.public_to_head)
    S2 = branch.shared_secret(attacker.public_to_branch)
    malory_S1 = attacker.learn_head_secret(head.public_value)
    malory_S2 = attacker.learn_branch_secret(branch.public_value)
    print(f"Head Office-Malory key S1={S1}")
    print(f"Malory-Branch key S2={S2}")
    print(f"Malory calculates S1={malory_S1}, S2={malory_S2}")
    print("S1 != S2:", S1 != S2)

    print("\nPART (b): MESSAGE MODIFICATION")
    original = "PAY 1000"
    cipher_to_malory = shift_encrypt(original, S1)
    print("Head Office original message:", original)
    print("Encrypted message sent to Malory:", cipher_to_malory)
    malory_plain = shift_decrypt(cipher_to_malory, S1)
    print("Malory decrypts:", malory_plain)
    changed = "PAY 9000"
    print("Malory changes message to:", changed)
    changed_cipher = shift_encrypt(changed, S2)
    print("Malory re-encrypts for Branch:", changed_cipher)
    branch_plain = shift_decrypt(changed_cipher, S2)
    print("Branch finally decrypts:", branch_plain)

    print("\nPART (c): RSA SIGNATURE COUNTERMEASURE")
    rsa_n, rsa_e, rsa_d = 8633, 5, 5069
    signature = rsa_sign(head.public_value, rsa_n, rsa_d)
    print(f"Head Office signs A={head.public_value}; signature={signature}")
    print("Branch verifies genuine A:", rsa_verify(head.public_value, signature, rsa_n, rsa_e))

    substituted = attacker.public_to_branch
    print(f"Malory substitutes public value {substituted}")
    print("Verification of substituted value using genuine signature:",
          rsa_verify(substituted, signature, rsa_n, rsa_e))

    print("\nPART (d): EXPLANATION")
    print("A digital signature binds the Head Office identity to its DH public value.")
    print("Changing A to Malory's value makes signature verification fail.")
    print("The branch must still trust that the RSA public key (n, e) really belongs to the Head Office.")
    print("In practice, this requires a trusted certificate authority or another authenticated key-distribution method.")

if __name__ == "__main__":
    main()
