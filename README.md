# licence-verifier

> This is a scratch repository for experiments; its base branch is an empty skeleton and nothing here is meant to be merged. Each open pull request is one experiment, written by an airlock worker and passing all 185 hidden tests: [#1](https://github.com/floyda/licence-verifier-thin/pull/1) from a ticket one line long, on Sonnet 5.5; [#2](https://github.com/floyda/licence-verifier-thin/pull/2) from the same ticket on Haiku 5.5; [#3](https://github.com/floyda/licence-verifier-thin/pull/3) from a specification made ambiguous on purpose, which passed in its third round after the owner answered twice. It is part of the worked example for [airlock](https://github.com/floyda/airlock), a software factory on one Mac in which a model codes each ticket in a sandbox and tests it never sees decide whether the work passes. The record of how it was built, with every run and figure, is in [airlock-lab](https://github.com/floyda/airlock-lab).

The program on the device that verifies a licence file offline, using public keys it already holds, before it reads anything inside it.
The contract it meets is the licence specification, kept in the `licence-spec` repository and not here.
The code is written by airlock workers from tickets, each reviewed and merged by a person.
`PROJECT-CONTRACT.md` says what this project provides for airlock to build and test it.
