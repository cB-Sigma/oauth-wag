# Contributing

- The behaviour of every library is defined by [docs/design.md](docs/design.md)
  and the vectors in [spec/](spec/). A behaviour change starts there: update the
  contract, add or change cases in `spec/generator/generate.py`, run
  `python spec/generator/generate.py`, then make every language pass.
- Never edit `spec/vectors/*.json` by hand; CI regenerates them and fails on a
  difference.
- Each language directory has its own tests, which include the shared vectors:
  `python/` (`pytest`), `typescript/` (`npm test`), `rust/` (`cargo test --all-features`).
- Security-relevant changes get a review against the contract before merging.
