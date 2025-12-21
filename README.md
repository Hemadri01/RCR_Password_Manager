# RCR 32/64 Stream Cipher Password Manager

This project implements the **RCR 32/64 stream cipher** as part of a password manager assignment. 

https://doi.org/10.1093/comjnl/bxad084

The implementation is written in **C** and relies on **OpenSSL** and **libsodium** for cryptographic support functions.

## Requirements

- C compiler (GCC recommended)
- OpenSSL development libraries
- libsodium development libraries

## Installation of Dependencies

## OpenSSL Installation ##

Tested on OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)

**Linux (Debian / Ubuntu)**

sudo apt update
sudo apt install libssl-dev

**macOS (Homebrew)**

brew install openssl

If OpenSSL installed via Homebrew is not detected automatically, you may need to specify include and library paths during compilation.

**Windows (vcpkg)**

vcpkg install openssl



## libsodium Installation ###

Tested on Version: 1.0.18-1build3

**Linux (Debian / Ubuntu)**

sudo apt update
sudo apt install libsodium-dev

**macOS (Homebrew)**

brew install libsodium

**Windows (vcpkg)**

vcpkg install libsodium
