# menjelaskan bahwa RSA buku teks ini tanpa padding dan hanya untuk pembelajaran
from dataclasses import dataclass

from mathcore import gcd, mod_inverse, mod_pow, is_probable_prime, generate_prime, euler_phi_semiprime


# menyimpan satu pasang kunci RSA: n = p*q, phi = (p-1)(q-1), e publik, dan d privat
@dataclass
class RSAKey:
    p: int
    q: int
    n: int
    phi: int
    e: int
    d: int
    dp: int
    dq: int
    q_inv: int


# menyiapkan fungsi pembuatan kunci

# memilih eksponen publik kecil yang relatif prima dengan phi
def _choose_e(phi: int) -> int:
    if phi <= 3:
        raise ValueError("phi(n) terlalu kecil untuk memilih e.")
    for e in (65537, 257, 17, 5, 3):
        if e < phi and gcd(e, phi) == 1:
            return e
    for e in range(3, phi, 2):
        if gcd(e, phi) == 1:
            return e
    raise ValueError("Tidak ditemukan eksponen publik yang valid.")


# membuat kunci dari dua prima p dan q; e dipilih otomatis oleh _choose_e jika tidak diberikan
def make_key(p: int, q: int, e: int | None = None) -> RSAKey:
    if not is_probable_prime(p):
        raise ValueError(f"p = {p} bukan bilangan prima.")
    if not is_probable_prime(q):
        raise ValueError(f"q = {q} bukan bilangan prima.")
    phi = euler_phi_semiprime(p, q)
    if e is None:
        e = _choose_e(phi)
    if not 1 < e < phi:
        raise ValueError(f"e harus memenuhi 1 < e < phi(n) = {phi}.")
    if gcd(e, phi) != 1:
        raise ValueError(f"e = {e} tidak relatif prima dengan phi(n) = {phi}.")
    d = mod_inverse(e, phi)
    dp = d % (p - 1)
    dq = d % (q - 1)
    q_inv = mod_inverse(q, p)
    return RSAKey(p=p, q=q, n=p * q, phi=phi, e=e, d=d, dp=dp, dq=dq, q_inv=q_inv)


# membuat kunci acak dengan modulus n sepanjang bits bit (min 16)
def generate_key(bits: int) -> RSAKey:
    if bits < 16:
        raise ValueError("Panjang kunci minimal 16 bit.")
    half = bits // 2
    while True:
        p = generate_prime(half, top_two=True)
        q = generate_prime(bits - half, top_two=True)
        if p != q and (p * q).bit_length() == bits:
            return make_key(p, q)


# menyiapkan fungsi enkoding Rosen

# menentukan lebar blok (2N digit) agar 2525...25 tetap lebih kecil dari n
def rosen_block_digits(n: int) -> int:
    if n <= 25:
        raise ValueError("Mode Rosen memerlukan n > 25.")
    pairs = 1
    while int("25" * (pairs + 1)) < n:
        pairs += 1
    return 2 * pairs


# mengambil huruf A-Z saja dan mengubahnya menjadi huruf besar
def rosen_clean_letters(text: str) -> str:
    return "".join(ch.upper() for ch in text if ch.isascii() and ch.isalpha())


# mengembalikan karakter selain huruf dan spasi agar CLI dapat memberi peringatan
def rosen_dropped_chars(text: str) -> str:
    return "".join(ch for ch in text if not (ch.isascii() and ch.isalpha()) and not ch.isspace())


# mengubah teks menjadi blok angka (A=00 sampai Z=25), blok terakhir diisi X jika kurang
def rosen_encode(text: str, n: int) -> tuple[list[int], int]:
    width = rosen_block_digits(n)
    letters = rosen_clean_letters(text)
    if not letters:
        raise ValueError("Tidak ada huruf A-Z pada teks.")
    digits = "".join(f"{ord(ch) - ord('A'):02d}" for ch in letters)
    while len(digits) % width != 0:
        digits += "23"                       # isi dengan huruf X (23) sampai panjangnya sesuai
    return [int(digits[i:i + width]) for i in range(0, len(digits), width)], width


# kebalikan rosen_encode; panjang asli membuang padding tanpa menghapus X asli
def rosen_decode(blocks: list[int], width: int, message_length: int | None = None) -> str:
    digits = ""
    for block in blocks:
        if block < 0 or block >= 10 ** width:
            raise ValueError(f"Blok {block} tidak muat dalam {width} digit.")
        digits += f"{block:0{width}d}"
    letters = ""
    for i in range(0, len(digits), 2):
        value = int(digits[i:i + 2])
        if value > 25:
            raise ValueError("Hasil bukan pesan huruf yang valid (kunci salah atau data rusak).")
        letters += chr(ord("A") + value)
    if message_length is not None:
        if not 0 <= message_length <= len(letters):
            raise ValueError(f"Panjang pesan harus berada pada 0 sampai {len(letters)} huruf.")
        padding = letters[message_length:]
        if any(char != "X" for char in padding):
            raise ValueError("Panjang pesan tidak cocok dengan padding X pada blok hasil dekripsi.")
        letters = letters[:message_length]
    return letters


# menyiapkan fungsi enkripsi dan dekripsi

# memastikan setiap blok berada di antara 0 dan n-1
def _check_range(blocks: list[int], n: int) -> None:
    for block in blocks:
        if block < 0 or block >= n:
            raise ValueError(f"Blok {block} harus berada pada 0 <= blok < n = {n}.")


# mengenkripsi tiap blok dengan C = M^e mod n
def encrypt_blocks(blocks: list[int], e: int, n: int, log: list | None = None) -> list[int]:
    _check_range(blocks, n)
    return [mod_pow(m, e, n, log) for m in blocks]


# mendekripsi tiap blok dengan M = C^d mod n
def decrypt_blocks(blocks: list[int], d: int, n: int, log: list | None = None) -> list[int]:
    _check_range(blocks, n)
    return [mod_pow(c, d, n, log) for c in blocks]


# mendekripsi tiap blok dengan teorema sisa Tiongkok
def decrypt_blocks_crt(blocks: list[int], key: RSAKey, log: list | None = None) -> list[int]:
    _check_range(blocks, key.n)
    results = []
    for c in blocks:
        m_p = mod_pow(c % key.p, key.dp, key.p)
        m_q = mod_pow(c % key.q, key.dq, key.q)
        h = (key.q_inv * (m_p - m_q)) % key.p
        message = m_q + h * key.q
        results.append(message)
        if log is not None:
            log.append(f"C={c}: m_p={m_p}, m_q={m_q}, h={h}, m={message}")
    return results


# tanda tangan versi kuliah : S = x^d mod n dengan kunci privat (tanpa hash)
def sign_blocks(blocks: list[int], d: int, n: int) -> list[int]:
    return decrypt_blocks(blocks, d, n)


# verifikasi tanda tangan : x = S^e mod n dengan kunci publik
def verify_blocks(blocks: list[int], e: int, n: int) -> list[int]:
    return encrypt_blocks(blocks, e, n)


# mengenkripsi teks dengan kunci publik (n, e); hasilnya blok plaintext, lebar blok, dan blok ciphertext
def encrypt_text(text: str, pub: tuple[int, int],
                 log: list | None = None) -> tuple[list[int], int, list[int]]:
    n, e = pub
    plain, width = rosen_encode(text, n)
    return plain, width, encrypt_blocks(plain, e, n, log)


# mendekripsi blok ciphertext, lalu mengubahnya kembali menjadi teks
def decrypt_text(blocks: list[int], key: RSAKey, log: list | None = None, *, use_crt: bool = False,
                 message_length: int | None = None) -> str:
    if use_crt:
        plain = decrypt_blocks_crt(blocks, key, log)
    else:
        plain = decrypt_blocks(blocks, key.d, key.n, log)
    return rosen_decode(plain, rosen_block_digits(key.n), message_length)


# menyiapkan fungsi pemformatan blok

# menampilkan blok dengan nol di depan, misalnya 0981 0461
def format_blocks(blocks: list[int], width: int) -> str:
    return " ".join(f"{b:0{width}d}" for b in blocks)


# membaca teks berisi angka (dipisah spasi / koma) menjadi daftar bilangan bulat
def parse_blocks(text: str) -> list[int]:
    pieces = text.replace(",", " ").replace(";", " ").split()
    if not pieces:
        raise ValueError("Tidak ada blok bilangan yang dimasukkan.")
    for piece in pieces:
        if not piece.isdigit():
            raise ValueError(f"'{piece}' bukan bilangan bulat tak negatif.")
    return [int(piece) for piece in pieces]
