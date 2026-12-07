# Notice

## PQSB, by Espresso Systems

The PQSB scheme ("Practical Quantum Safe Bitcoin", SegWit with pins), its security analysis and its reference tool
`qsb2` are by **Espresso Systems**: https://github.com/EspressoSystems/PQSB

`pqsb-vault.js` and `onchain/unlock/pqsb-unlock.js` are independent JavaScript ports of the logic of `qsb2`
(tested against commit `944bc93`). They build the same locks and the same transactions, byte for byte. No file from
the PQSB repository is copied here: the tests and `unlock.mjs` use a separate clone of it, which you provide.

Thanks to Espresso Systems for making PQSB for the community.

## Pixelify Sans

The pages in `onchain/` embed the Pixelify Sans font (variable, Latin subset):
Copyright 2021 The Pixelify Sans Project Authors (https://github.com/eifetx/Pixelify-Sans).
Licensed under the SIL Open Font License, Version 1.1: https://openfontlicense.org

## Everything else

Harto's code in this repository is dedicated to the public domain under CC0 1.0 Universal (see `LICENSE`).
