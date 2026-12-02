#!/usr/bin/env python3
"""
CLI-утиліта для симетричного шифрування DES (режим CBC) та обчислення CBC-MAC.
"""

import argparse
import sys


def cmd_enc(args: argparse.Namespace) -> int:
    raise NotImplementedError("Шифрування CBC буде додано")


def cmd_dec(args: argparse.Namespace) -> int:
    raise NotImplementedError("Розшифрування CBC буде додано")


def cmd_mac(args: argparse.Namespace) -> int:
    raise NotImplementedError("Обчислення CBC-MAC буде додано")


def cmd_verify(args: argparse.Namespace) -> int:
    raise NotImplementedError("Перевірка CBC-MAC буде додана")


def cmd_interactive(args: argparse.Namespace) -> int:
    raise NotImplementedError("Інтерактивний режим буде додано")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="des_tool.py",
        description="DES (CBC + PKCS#7) та CBC-MAC з підтримкою Encrypt-then-MAC",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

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
    except NotImplementedError as exc:
        print(f"[INFO] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())