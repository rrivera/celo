// Package celo encrypts and obfuscates local files and streams across platforms
// without terminal or GUI dependencies.
//
// Celo aims to provide an extremely friendly approach for users to encrypt or
// obfuscate arbitrary files without deep cryptography knowledge.
//
// Celo offers two ways to protect files depending on your goal:
//
//   - Encryption: provides full confidentiality and tamper detection for files
//     and streams of any size, producing .celo outputs and requiring either a
//     user-defined passphrase for key derivation or a reusable keyfile.
//   - Obfuscation: encrypts files using a randomly generated key stored inside
//     the output .celob file. Useful for hiding content from previews,
//     thumbnails, and casual browsing almost instantly without duplicating the
//     file on disk. It trades full confidentiality for speed and convenience,
//     removing the need to remember a phrase or manage keys. Note that while
//     the output file is technically encrypted, the key is stored alongside it,
//     making it fairly easy for a third party to decrypt. Prefer encryption if
//     the intention is full confidentiality.
//
// For large files, obfuscation only scrambles the start, the end, and small
// slices throughout the middle so it finishes almost immediately without
// rewriting the entire file. If you want extra control, obfuscation can also
// require a passphrase or keyfile instead of storing the key inside the file.
package celo
