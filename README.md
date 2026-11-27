# RCR-32/64 Password Manager

This C course project demonstrates password-based file encryption and decryption using the RCR-32/64 stream cipher. Its technical design takes inspiration from the layered approach described in the [Bitwarden Security Whitepaper](https://bitwarden.com/help/bitwarden-security-white-paper/): derive keys from account credentials, separate keys by purpose, encrypt data, and authenticate the result.

This is an educational prototype, not a Bitwarden client or a production password manager. RCR is a non-standard cipher, and this project has not been independently audited. Do not use it to protect real passwords or sensitive data.

## Project contents

| Path | Description |
| --- | --- |
| `RCR.c` | Protected password-manager implementation supplied with the project files. |
| `RCR_basic.c` | Basic standalone RCR implementation retained from the GitHub repository. |
| `docs/Cryptanalysis_Project_Report.pdf` | Course project report describing the design decisions and security analysis. |
| `examples/demo.txt` | Short text input used in the recent terminal screenshots. |
| `examples/utf16test.docx` | Generated Unicode document used to test encryption/decryption round-trip preservation. |
| `file_compare.py` | Interactive helper for comparing two files byte for byte. |
| `docs/Screenshot from 2026-11-27 16-13-55.png` | Screenshot of the sample encryption run. |
| `docs/Screenshot from 2026-11-27 16-16-13.png` | Screenshot of the sample decryption run. |
| `docs/compare.png` | Screenshot of the comparison result. |
| `docs/enc_dec.png` | Encryption/decryption of the Unicode DOCX test document. |
| `docs/bit_compare.png` | Byte-for-byte comparison of the original and decrypted DOCX files. |

The RCR paper that informed the project is *Revisiting the Software-Efficient Stream Ciphers RCR-64 and RCR-32*, published in *The Computer Journal* (2024). [DOI: 10.1093/comjnl/bxad084](https://doi.org/10.1093/comjnl/bxad084).

## Technical design

The project report describes the Bitwarden whitepaper as a design reference for composing key derivation, key separation, encryption, and authentication. This project adapts those ideas for a file-encryption assignment; it does not implement Bitwarden's vault format or client protocol.

The reported design flow is:

1. **Derive a master key.** The user selects PBKDF2-HMAC-SHA256 or Argon2id. The report specifies 600,000 PBKDF2 iterations using SHA-256 of the email as salt, or Argon2id with 64 MiB of memory, three passes, and two parallel threads.
2. **Separate key purposes.** HKDF-SHA256 derives independent encryption, IV, and authentication material from the master key, using separate context strings.
3. **Encrypt as a stream.** The derived encryption key and 384-bit IV initialize RCR-32 or RCR-64. The report follows the RCR paper's recommendation of a 256-bit key and 384-bit IV.
4. **Authenticate the ciphertext.** The program uses an encrypt-then-MAC construction with HMAC-SHA256, processing file data incrementally and appending an authentication tag to the encrypted output.

The report describes departures from the Bitwarden design it studied: this assignment uses RCR in place of Bitwarden's vault-encryption scheme and SHA-256-based components in place of some primitives discussed in the report. The implementation demonstrates cryptographic composition; it does not reproduce Bitwarden's vault format or client protocol.

## Security analysis and limits

The project report discusses differential, linear, algebraic, cube, time-memory-data trade-off, guess-and-determine, distinguishing, cache-timing, and carry-flag attacks. Its conclusions are an educational analysis based on the cited RCR paper and the project's implementation; they are not a formal proof or an independent security audit. The report also identifies further testing and performance evaluation as future work. Password strength remains a practical limit, regardless of the KDF used.

## Screenshots

### Encryption and decryption

These captures show the program encrypting and decrypting the included `examples/demo.txt` sample (copied to `demo.txt` in the temporary run directory). They use placeholder credentials: `demo@example.invalid` and `demo-only`.

![Terminal showing the demo encryption run](<docs/Screenshot from 2026-11-27 16-13-55.png>)

![Terminal showing the demo decryption run](<docs/Screenshot from 2026-11-27 16-16-13.png>)

### File comparison

After decryption, the comparison helper reports that the original and restored files are identical.

![Terminal showing the original and restored sample files compare as identical](<docs/compare.png>)

The text-file screenshots are a compact walkthrough. The DOCX test below serves a different purpose: it checks that a document containing generated UTF-16-derived Unicode text survives encryption and decryption unchanged. The included test document is byte-for-byte identical to the one used for the capture.

### UTF-16 text round-trip test

The DOCX fixture contains generated text from the UTF-16 test, including Greek, CJK characters, and emoji. It was used to check that encryption and decryption preserve the document data; the comparison capture reports that the original and restored DOCX files are identical byte for byte.

![Terminal showing encryption and decryption of the DOCX sample](docs/enc_dec.png)

![Terminal showing the original and decrypted DOCX files compare as identical](docs/bit_compare.png)

## Requirements

- GCC or another compatible C compiler
- OpenSSL development libraries (Tested on 3.0.13)
- libsodium development libraries (Tested on 1.0.18)

## Build

From this directory, compile the password-manager implementation with:

```sh
gcc -g -o RCR RCR.c -lcrypto -lsodium
```

## Run

Start the interactive program:

```sh
./RCR
```

Follow its prompts to choose an operation and KDF, provide the account email and master password, and enter the input and output file names. Keep the chosen KDF and credentials available when decrypting a file.

To reproduce the text screenshots, run encryption with `enc`, `demo@example.invalid`, `demo-only`, `Argon2id`, variant `64`, input `examples/demo.txt`, and output `demo-encrypted.rcr`. Then run decryption with `dec`, the same account and password, `Argon2id`, input `demo-encrypted.rcr`, and output `demo-restored.txt`. Compare `examples/demo.txt` and `demo-restored.txt` with `python3 file_compare.py`.

For the Unicode document test, use `examples/utf16test.docx` as input, encrypt it to a file such as `utf16test-encrypted.rcr`, and decrypt that file to `utf16test-restored.docx`. Compare the original and restored DOCX paths with `python3 file_compare.py`.

## Reference

Joseph, M., Sekar, G., and Balasubramanian, R. “Revisiting the Software-Efficient Stream Ciphers RCR-64 and RCR-32.” *The Computer Journal*, 67(4), 1590–1602. https://doi.org/10.1093/comjnl/bxad084
