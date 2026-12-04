#!/usr/bin/env python3
"""
CLI-утиліта для симетричного шифрування DES (режим CBC) та обчислення CBC-MAC.
"""

import argparse
import getpass
import hmac
import os
import string
import sys

BLOCK_SIZE = 8

# Початкова перестановка (Initial Permutation, 64 -> 64 біти)
IP = (
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9,  1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
)

# Кінцева перестановка (Final Permutation / IP^-1, 64 -> 64 біти)
FP = (
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9,  49, 17, 57, 25,
)

# Таблиця розширення у функції Фейстеля (32 -> 48 бітів)
E = (
    32, 1,  2,  3,  4,  5,
    4,  5,  6,  7,  8,  9,
    8,  9,  10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
)

# P-перестановка після S-блоків (32 -> 32 біти)
P = (
    16, 7,  20, 21,
    29, 12, 28, 17,
    1,  15, 23, 26,
    5,  18, 31, 10,
    2,  8,  24, 14,
    32, 27, 3,  9,
    19, 13, 30, 6,
    22, 11, 4,  25,
)

# Перестановка ключа PC-1 (64 -> 56 бітів, відкидає 8 бітів парності)
PC1 = (
    57, 49, 41, 33, 25, 17, 9,
    1,  58, 50, 42, 34, 26, 18,
    10, 2,  59, 51, 43, 35, 27,
    19, 11, 3,  60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7,  62, 54, 46, 38, 30, 22,
    14, 6,  61, 53, 45, 37, 29,
    21, 13, 5,  28, 20, 12, 4,
)

# Перестановка раундового ключа PC-2 (56 -> 48 бітів)
PC2 = (
    14, 17, 11, 24, 1,  5,
    3,  28, 15, 6,  21, 10,
    23, 19, 12, 4,  26, 8,
    16, 7,  27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
)

# Кількість циклічних зсувів вліво на кожному з 16 раундів
SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)

# 8 таблиць підстановки S-блоків (кожна 4x16, перетворює 6 бітів у 4 біти)
S_BOXES = (
    # S1
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    # S2
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    # S3
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    # S4
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    # S5
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    # S6
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    # S7
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    # S8
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)

# 4 слабкі ключі DES (усі 16 раундових підключів однакові; E_K(E_K(X)) = X)
WEAK_KEYS_HEX = frozenset(
    {
        "0101010101010101",
        "FEFEFEFEFEFEFEFE",
        "E0E0E0E0F1F1F1F1",
        "1F1F1F1F0E0E0E0E",
    }
)

# 12 напівслабких ключів DES (6 пар K1, K2, де E_K1(E_K2(X)) = X)
SEMI_WEAK_KEYS_HEX = frozenset(
    {
        "01FE01FE01FE01FE",
        "FE01FE01FE01FE01",
        "1FE01FE00EF10EF1",
        "E01FE01FF10EF10E",
        "01E001E001F101F1",
        "E001E001F101F101",
        "1FFE1FFE0EFE0EFE",
        "FE1FFE1FFE0EFE0E",
        "011F011F010E010E",
        "1F011F010E010E01",
        "E0FEE0FEF1FEF1FE",
        "FEE0FEE0FEF1FEF1",
    }
)

# Маска 56 значущих бітів ключа (обнуляє молодший біт парності в кожному байті)
KEY_PARITY_MASK = 0xFEFEFEFEFEFEFEFE

WEAK_KEYS_MASKED = frozenset(
    int(k, 16) & KEY_PARITY_MASK for k in WEAK_KEYS_HEX
)
SEMI_WEAK_KEYS_MASKED = frozenset(
    int(k, 16) & KEY_PARITY_MASK for k in SEMI_WEAK_KEYS_HEX
)


def is_valid_hex_16(value: str) -> bool:
    """Перевіряє, що рядок складається рівно з 16 шістнадцяткових символів."""
    return len(value) == 16 and all(ch in string.hexdigits for ch in value)


def check_odd_parity(key_bytes: bytes) -> list[int]:
    """Повертає 1-базовані номери байтів, у яких порушено непарну парність."""
    bad_bytes: list[int] = []
    for index, byte_val in enumerate(key_bytes, start=1):
        if byte_val.bit_count() % 2 == 0:
            bad_bytes.append(index)
    return bad_bytes


def validate_and_parse_key(key_hex: str, warn_parity: bool = True) -> bytes:
    """
    Перевіряє ключ DES:
    1) рівно 16 шістнадцяткових символів (8 байтів);
    2) перевірка бітів непарної парності кожного байта (повідомлення при порушенні);
    3) відхилення 4 слабких і 12 напівслабких ключів.
    """
    if not is_valid_hex_16(key_hex):
        raise ValueError(
            "Ключ повинен містити рівно 16 шістнадцяткових символів (0-9, A-F)."
        )

    key_bytes = bytes.fromhex(key_hex)

    bad_parity_positions = check_odd_parity(key_bytes)
    if bad_parity_positions and warn_parity:
        positions_str = ", ".join(str(pos) for pos in bad_parity_positions)
        print(
            f"[WARNING] Порушення непарної парності ключа у байтах: {positions_str} "
            "(молодший біт кожного байта має доповнювати кількість одиниць до непарної).",
            file=sys.stderr,
        )

    key_masked = int.from_bytes(key_bytes, "big") & KEY_PARITY_MASK
    if key_masked in WEAK_KEYS_MASKED:
        raise ValueError(
            f"Ключ {key_hex.upper()} відхилено: це один із 4 слабких ключів DES."
        )
    if key_masked in SEMI_WEAK_KEYS_MASKED:
        raise ValueError(
            f"Ключ {key_hex.upper()} відхилено: це один із 12 напівслабких ключів DES."
        )

    return key_bytes


def permute(block: int, table: tuple[int, ...], in_bits: int) -> int:
    """Виконує бітову перестановку за таблицею (нумерація бітів з 1 від старшого)."""
    result = 0
    for pos in table:
        bit = (block >> (in_bits - pos)) & 1
        result = (result << 1) | bit
    return result


def left_rotate_28(value: int, shift: int) -> int:
    """Циклічний зсув 28-бітового половинного ключа вліво."""
    return ((value << shift) | (value >> (28 - shift))) & 0x0FFFFFFF


def generate_subkeys(key_bytes: bytes) -> list[int]:
    """Генерує 16 48-бітових раундових підключів із 8-байтового ключа DES."""
    if len(key_bytes) != BLOCK_SIZE:
        raise ValueError("Ключ DES повинен мати довжину рівно 8 байтів.")

    key_int = int.from_bytes(key_bytes, "big")
    key_56 = permute(key_int, PC1, 64)

    c = (key_56 >> 28) & 0x0FFFFFFF
    d = key_56 & 0x0FFFFFFF

    subkeys: list[int] = []
    for shift in SHIFTS:
        c = left_rotate_28(c, shift)
        d = left_rotate_28(d, shift)
        cd = (c << 28) | d
        subkeys.append(permute(cd, PC2, 56))
    return subkeys


def feistel(right: int, subkey: int) -> int:
    """Раундова функція Фейстеля F(R, K): розширення E -> XOR -> S-блоки -> перестановка P."""
    expanded = permute(right, E, 32)
    xored = expanded ^ subkey

    s_output = 0
    for i in range(8):
        chunk = (xored >> (42 - 6 * i)) & 0x3F
        row = ((chunk >> 4) & 0x2) | (chunk & 0x1)
        col = (chunk >> 1) & 0x0F
        s_output = (s_output << 4) | S_BOXES[i][row][col]

    return permute(s_output, P, 32)


def des_process_block(block: bytes, subkeys: list[int], decrypt: bool = False) -> bytes:
    """Шифрує або розшифровує один 8-байтовий блок за допомогою 16 раундів Фейстеля."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("Розмір блоку DES повинен становити 8 байтів.")

    block_int = int.from_bytes(block, "big")
    permuted = permute(block_int, IP, 64)

    left = (permuted >> 32) & 0xFFFFFFFF
    right = permuted & 0xFFFFFFFF

    round_keys = reversed(subkeys) if decrypt else subkeys
    for rk in round_keys:
        left, right = right, left ^ feistel(right, rk)

    # Фінальний обмін половин (R16 || L16) перед перестановкою FP
    preoutput = (right << 32) | left
    cipher_int = permute(preoutput, FP, 64)
    return cipher_int.to_bytes(BLOCK_SIZE, "big")


def des_encrypt_block(block: bytes, subkeys: list[int]) -> bytes:
    return des_process_block(block, subkeys, decrypt=False)


def des_decrypt_block(block: bytes, subkeys: list[int]) -> bytes:
    return des_process_block(block, subkeys, decrypt=True)


def trace_des_block(
    block: bytes, key_bytes: bytes
) -> tuple[int, int, list[tuple[int, int, int, int]], bytes]:
    """
    Виконує покрокове шифрування 8-байтового блоку та повертає:
    (L0, R0, список (номер_раунду, підключ_Ki, Li, Ri), шифроблок).
    """
    if len(block) != BLOCK_SIZE:
        raise ValueError("Розмір блоку DES повинен становити 8 байтів.")

    subkeys = generate_subkeys(key_bytes)
    block_int = int.from_bytes(block, "big")
    permuted = permute(block_int, IP, 64)

    left = (permuted >> 32) & 0xFFFFFFFF
    right = permuted & 0xFFFFFFFF
    l0, r0 = left, right

    rounds: list[tuple[int, int, int, int]] = []
    for round_num, rk in enumerate(subkeys, start=1):
        left, right = right, left ^ feistel(right, rk)
        rounds.append((round_num, rk, left, right))

    preoutput = (right << 32) | left
    cipher_int = permute(preoutput, FP, 64)
    return l0, r0, rounds, cipher_int.to_bytes(BLOCK_SIZE, "big")


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Виконує побайтовий XOR двох послідовностей однакової довжини."""
    if len(a) != len(b):
        raise ValueError("Довжини блоків для XOR повинні збігатися.")
    return bytes(x ^ y for x, y in zip(a, b))


def pad_pkcs7(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """
    Доповнює байти за стандартом PKCS#7 до кратності block_size.
    Якщо довжина кратна 8, додає повний блок 08 08 08 08 08 08 08 08.
    """
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def unpad_pkcs7(padded_data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Перевіряє та знімає доповнення PKCS#7 з розшифрованих байтів."""
    if not padded_data or len(padded_data) % block_size != 0:
        raise ValueError("Некоректна довжина розшифрованих даних для PKCS#7.")

    pad_len = padded_data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError(
            "Помилка розшифрування: некоректне значення доповнення PKCS#7 (невірний ключ або пошкоджений файл)."
        )

    if any(byte != pad_len for byte in padded_data[-pad_len:]):
        raise ValueError(
            "Помилка розшифрування: пошкоджені байти доповнення PKCS#7 (невірний ключ або пошкоджений файл)."
        )

    return padded_data[:-pad_len]


def cbc_encrypt_raw(plaintext: bytes, key_bytes: bytes, iv: bytes) -> bytes:
    """Шифрує довільні байти у режимі DES-CBC із заданим 8-байтовим IV (повертає лише шифротекст)."""
    if len(iv) != BLOCK_SIZE:
        raise ValueError("Вектор ініціалізації IV повинен мати довжину 8 байтів.")

    subkeys = generate_subkeys(key_bytes)
    padded = pad_pkcs7(plaintext, BLOCK_SIZE)

    prev_block = iv
    cipher_chunks: list[bytes] = []
    for offset in range(0, len(padded), BLOCK_SIZE):
        block = padded[offset : offset + BLOCK_SIZE]
        xored = xor_bytes(block, prev_block)
        cipher_block = des_encrypt_block(xored, subkeys)
        cipher_chunks.append(cipher_block)
        prev_block = cipher_block

    return b"".join(cipher_chunks)


def encrypt_bytes_cbc(plaintext: bytes, key_bytes: bytes) -> bytes:
    """Шифрує дані у режимі DES-CBC з випадковим IV: повертає IV (8 байтів) || шифротекст."""
    iv = os.urandom(BLOCK_SIZE)
    ciphertext = cbc_encrypt_raw(plaintext, key_bytes, iv)
    return iv + ciphertext


def decrypt_bytes_cbc(ciphertext_with_iv: bytes, key_bytes: bytes) -> bytes:
    """Розшифровує дані формату IV (8 байтів) || шифротекст у режимі DES-CBC."""
    if len(ciphertext_with_iv) < BLOCK_SIZE * 2:
        raise ValueError(
            "Зашифрований файл занадто короткий: очікується щонайменше 8 байтів IV та 8 байтів шифротексту."
        )
    if (len(ciphertext_with_iv) - BLOCK_SIZE) % BLOCK_SIZE != 0:
        raise ValueError(
            "Некоректний розмір зашифрованого файлу: довжина шифротексту не кратна 8 байтам."
        )

    iv = ciphertext_with_iv[:BLOCK_SIZE]
    ciphertext = ciphertext_with_iv[BLOCK_SIZE:]
    subkeys = generate_subkeys(key_bytes)

    prev_block = iv
    plain_chunks: list[bytes] = []
    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        cipher_block = ciphertext[offset : offset + BLOCK_SIZE]
        decrypted_block = des_decrypt_block(cipher_block, subkeys)
        plain_chunks.append(xor_bytes(decrypted_block, prev_block))
        prev_block = cipher_block

    return unpad_pkcs7(b"".join(plain_chunks), BLOCK_SIZE)


def compute_cbc_mac(data: bytes, key_bytes: bytes) -> bytes:
    """
    Обчислює 8-байтовий DES CBC-MAC:
    - режим CBC з нульовим вектором ініціалізації (00 00 00 00 00 00 00 00);
    - доповнення PKCS#7 (для даних довжиною, кратною 8, додається повний блок 0x08 * 8);
    - повертає останній 8-байтовий блок шифротексту.
    """
    zero_iv = b"\x00" * BLOCK_SIZE
    cbc_output = cbc_encrypt_raw(data, key_bytes, zero_iv)
    return cbc_output[-BLOCK_SIZE:]


def verify_cbc_mac(data: bytes, key_bytes: bytes, expected_tag_hex: str) -> bool:
    """Перевіряє CBC-MAC у константному часі."""
    if not is_valid_hex_16(expected_tag_hex):
        raise ValueError(
            "MAC-тег повинен містити рівно 16 шістнадцяткових символів (0-9, A-F)."
        )
    actual_tag_hex = compute_cbc_mac(data, key_bytes).hex().lower()
    return hmac.compare_digest(actual_tag_hex, expected_tag_hex.lower())


def run_nist_self_test() -> None:
    """Перевіряє всі 5 тестових векторів розділу 2, валідацію ключів, PKCS#7, CBC та CBC-MAC."""
    # Вектор 1 і Вектор 2 (один блок DES)
    single_block_vectors = [
        (
            "133457799BBCDFF1",
            bytes.fromhex("0123456789ABCDEF"),
            bytes.fromhex("85E813540F0AB405"),
        ),
        (
            "0123456789ABCDEF",
            b"Now is t",
            bytes.fromhex("3FA40E8A984D4815"),
        ),
    ]
    for key_hex, plaintext, expected_ciphertext in single_block_vectors:
        key = validate_and_parse_key(key_hex, warn_parity=False)
        subkeys = generate_subkeys(key)
        ciphertext = des_encrypt_block(plaintext, subkeys)
        if ciphertext != expected_ciphertext:
            raise AssertionError(
                f"Помилка шифрування DES: очікувалося {expected_ciphertext.hex().upper()}, "
                f"отримано {ciphertext.hex().upper()}"
            )
        decrypted = des_decrypt_block(ciphertext, subkeys)
        if decrypted != plaintext:
            raise AssertionError(
                f"Помилка розшифрування DES: очікувалося {plaintext.hex().upper()}, "
                f"отримано {decrypted.hex().upper()}"
            )

    # Вектор 3: Ланцюжок CBC (FIPS 81), IV = 1234567890ABCDEF
    fips81_key = validate_and_parse_key("0123456789ABCDEF", warn_parity=False)
    fips81_iv = bytes.fromhex("1234567890ABCDEF")
    fips81_msg = b"Now is the time for all "
    expected_cbc_prefix = bytes.fromhex(
        "E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6"
    )
    cbc_cipher = cbc_encrypt_raw(fips81_msg, fips81_key, fips81_iv)
    assert len(cbc_cipher) == 32  # 24 байти даних + 8 байтів блоку доповнення PKCS#7
    assert cbc_cipher[:24] == expected_cbc_prefix
    assert decrypt_bytes_cbc(fips81_iv + cbc_cipher, fips81_key) == fips81_msg

    # Вектор 4: MAC для ASCII "Now is the time for all "
    assert compute_cbc_mac(fips81_msg, fips81_key).hex().upper() == "11B27D834A55577B"

    # Вектор 5: MAC порожнього файлу
    assert compute_cbc_mac(b"", fips81_key).hex().upper() == "086F9A1D74C94D4E"

    # Перевірка відхилення 4 слабких та 12 напівслабких ключів
    for bad_key in WEAK_KEYS_HEX | SEMI_WEAK_KEYS_HEX:
        try:
            validate_and_parse_key(bad_key, warn_parity=False)
        except ValueError:
            continue
        raise AssertionError(f"Слабкий/напівслабкий ключ {bad_key} не було відхилено.")

    # Перевірка повного циклу Encrypt-then-MAC з двома різними ключами
    k_enc = validate_and_parse_key("133457799BBCDFF1", warn_parity=False)
    k_mac = validate_and_parse_key("0E329232EA6D0D73", warn_parity=False)
    sample_data = "Привіт, DES-CBC! Довільні байти: \x00\xff\x10\x80".encode("utf-8")

    encrypted_blob = encrypt_bytes_cbc(sample_data, k_enc)
    tag_hex = compute_cbc_mac(encrypted_blob, k_mac).hex().upper()
    assert verify_cbc_mac(encrypted_blob, k_mac, tag_hex) is True

    tampered = bytearray(encrypted_blob)
    tampered[-1] ^= 0x01
    assert verify_cbc_mac(bytes(tampered), k_mac, tag_hex) is False
    assert decrypt_bytes_cbc(encrypted_blob, k_enc) == sample_data


def execute_enc(key_hex: str, input_file: str, output_file: str) -> int:
    key_bytes = validate_and_parse_key(key_hex)
    with open(input_file, "rb") as f_in:
        plaintext = f_in.read()

    encrypted = encrypt_bytes_cbc(plaintext, key_bytes)

    with open(output_file, "wb") as f_out:
        f_out.write(encrypted)
    return 0


def execute_dec(key_hex: str, input_file: str, output_file: str) -> int:
    key_bytes = validate_and_parse_key(key_hex)
    with open(input_file, "rb") as f_in:
        ciphertext_with_iv = f_in.read()

    decrypted = decrypt_bytes_cbc(ciphertext_with_iv, key_bytes)

    with open(output_file, "wb") as f_out:
        f_out.write(decrypted)
    return 0


def execute_mac(key_hex: str, input_file: str) -> int:
    key_bytes = validate_and_parse_key(key_hex)
    with open(input_file, "rb") as f_in:
        data = f_in.read()

    tag = compute_cbc_mac(data, key_bytes)
    print(tag.hex().upper())
    return 0


def execute_verify(key_hex: str, input_file: str, tag_hex: str) -> int:
    key_bytes = validate_and_parse_key(key_hex)
    with open(input_file, "rb") as f_in:
        data = f_in.read()

    if verify_cbc_mac(data, key_bytes, tag_hex):
        print("OK")
        return 0

    print("FAIL")
    return 1


def cmd_test(_: argparse.Namespace) -> int:
    run_nist_self_test()
    print("All 5 test vectors, weak-key, PKCS#7, CBC & CBC-MAC checks: OK")
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    key_bytes = validate_and_parse_key(args.key_hex, warn_parity=True)
    if not is_valid_hex_16(args.block_hex):
        raise ValueError(
            "Вхідний блок повинен містити рівно 16 шістнадцяткових символів (8 байтів)."
        )

    block_bytes = bytes.fromhex(args.block_hex)
    l0, r0, rounds, ciphertext = trace_des_block(block_bytes, key_bytes)

    print(f"Key        : {key_bytes.hex().upper()}")
    print(f"Plaintext  : {block_bytes.hex().upper()}")
    print(f"After IP   : L0 = {l0:08X}   R0 = {r0:08X}")
    print("-" * 52)
    print(f"{'Round':<6} | {'Subkey Ki (48-bit)':<18} | {'Li':<8} | {'Ri':<8}")
    print("-" * 52)
    for round_num, rk, left, right in rounds:
        print(f"{round_num:<6} | {rk:012X}       | {left:08X} | {right:08X}")
    print("-" * 52)
    print(f"Ciphertext : {ciphertext.hex().upper()}")
    return 0


def cmd_check_key(args: argparse.Namespace) -> int:
    key_bytes = validate_and_parse_key(args.key_hex, warn_parity=True)
    print(f"Key {key_bytes.hex().upper()}: VALID")
    return 0


def cmd_enc(args: argparse.Namespace) -> int:
    return execute_enc(args.key_hex, args.input_file, args.output_file)


def cmd_dec(args: argparse.Namespace) -> int:
    return execute_dec(args.key_hex, args.input_file, args.output_file)


def cmd_mac(args: argparse.Namespace) -> int:
    return execute_mac(args.key_hex, args.input_file)


def cmd_verify(args: argparse.Namespace) -> int:
    return execute_verify(args.key_hex, args.input_file, args.tag_hex)


def cmd_interactive(_: argparse.Namespace) -> int:
    print("=== Інтерактивний режим DES-CBC / CBC-MAC ===")
    mode = input("Оберіть режим (enc / dec / mac / verify): ").strip().lower()
    if mode not in {"enc", "dec", "mac", "verify"}:
        raise ValueError("Невідомий режим. Доступні варіанти: enc, dec, mac, verify.")

    key_hex = getpass.getpass("Введіть ключ (16 hex-символів, введення приховано): ").strip()
    validate_and_parse_key(key_hex)

    input_file = input("Шлях до вхідного файлу: ").strip()

    if mode == "enc":
        output_file = input("Шлях до вихідного зашифрованого файлу: ").strip()
        code = execute_enc(key_hex, input_file, output_file)
        print(f"Файл успішно зашифровано у: {output_file}")
        return code

    if mode == "dec":
        output_file = input("Шлях до вихідного розшифрованого файлу: ").strip()
        code = execute_dec(key_hex, input_file, output_file)
        print(f"Файл успішно розшифровано у: {output_file}")
        return code

    if mode == "mac":
        return execute_mac(key_hex, input_file)

    tag_hex = input("Очікуваний MAC-тег (16 hex-символів): ").strip()
    return execute_verify(key_hex, input_file, tag_hex)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="des_tool.py",
        description="DES (CBC + PKCS#7) та CBC-MAC з підтримкою Encrypt-then-MAC",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # test
    p_test = subparsers.add_parser("test", help="Запустити самоперевірку всіх тестових векторів")
    p_test.set_defaults(func=cmd_test)

    # trace [KEYHEX] [BLOCKHEX]
    p_trace = subparsers.add_parser(
        "trace",
        help="Вивести 16 раундових ключів та значення L і R після кожного раунду DES",
    )
    p_trace.add_argument(
        "key_hex",
        nargs="?",
        default="133457799BBCDFF1",
        help="Ключ (16 hex-символів, за замовчуванням 133457799BBCDFF1)",
    )
    p_trace.add_argument(
        "block_hex",
        nargs="?",
        default="0123456789ABCDEF",
        help="Вхідний 8-байтовий блок (16 hex-символів, за замовчуванням 0123456789ABCDEF)",
    )
    p_trace.set_defaults(func=cmd_trace)

    # check-key KEYHEX
    p_chk = subparsers.add_parser("check-key", help="Перевірити формат, парність та стійкість ключа")
    p_chk.add_argument("key_hex", help="Ключ (16 hex-символів)")
    p_chk.set_defaults(func=cmd_check_key)

    # enc KEYHEX вхідний_файл вихідний_файл
    p_enc = subparsers.add_parser("enc", help="Зашифрувати файл у режимі DES-CBC")
    p_enc.add_argument("key_hex", help="Ключ (16 hex-символів)")
    p_enc.add_argument("input_file", help="Шлях до вхідного файлу")
    p_enc.add_argument("output_file", help="Шлях до вихідного файлу")
    p_enc.set_defaults(func=cmd_enc)

    # dec KEYHEX вхідний_файл вихідний_файл
    p_dec = subparsers.add_parser("dec", help="Розшифрувати файл у режимі DES-CBC")
    p_dec.add_argument("key_hex", help="Ключ (16 hex-символів)")
    p_dec.add_argument("input_file", help="Шлях до зашифрованого файлу")
    p_dec.add_argument("output_file", help="Шлях до розшифрованого файлу")
    p_dec.set_defaults(func=cmd_dec)

    # mac KEYHEX вхідний_файл
    p_mac = subparsers.add_parser("mac", help="Обчислити CBC-MAC для файлу")
    p_mac.add_argument("key_hex", help="Ключ (16 hex-символів)")
    p_mac.add_argument("input_file", help="Шлях до вхідного файлу")
    p_mac.set_defaults(func=cmd_mac)

    # verify KEYHEX вхідний_файл TAGHEX
    p_ver = subparsers.add_parser("verify", help="Перевірити CBC-MAC файлу")
    p_ver.add_argument("key_hex", help="Ключ (16 hex-символів)")
    p_ver.add_argument("input_file", help="Шлях до вхідного файлу")
    p_ver.add_argument("tag_hex", help="Очікуваний MAC-тег (16 hex-символів)")
    p_ver.set_defaults(func=cmd_verify)

    # interactive
    p_int = subparsers.add_parser(
        "interactive", help="Інтерактивний режим із прихованим введенням ключа"
    )
    p_int.set_defaults(func=cmd_interactive)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return args.func(args)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())