# Vault Genome — evidence

The measurements behind [Vault Genome](https://github.com/vault-genome/vaultgenome-core), as the machines wrote them: chip reports, signed receipts and policies, audit logs, console output, timings.

| | |
| --- | --- |
| [`claims/`](claims) | what Vault Genome claims, a page each: what was measured, on which chip and release, the run it rests on, the command that repeats it |
| [`runs/`](runs) | runs on hardware: `runs/<kit>/<UTC time of the run>/`, with the case between them where a kit has several; the captures of `aws-nitro` and `azure-sgx` stand by machine |
| [`proofs/`](proofs) | what ProVerif printed for the models of the protocols |
| [`readings/`](readings) | what verifiers written apart from each other read from the same records: AMD's reports, by the product, Google's go-sev-guest and VirTEE's snpguest; audit logs, by the product and the auditor's own verifier |
| [`releases/`](releases) | a release's files, images and servers, each with its record |
| [`reviews/`](reviews) | the reviews of the product's security: what was read, what was found, what was done about it |
| [`MANIFEST.sha256`](MANIFEST.sha256) | the SHA-256 of every file of `runs/`, `proofs/` and `readings/` |

The claims in one list are the product's [`VERIFIABLE-CLAIMS.md`](https://github.com/vault-genome/vaultgenome-core/blob/main/VERIFIABLE-CLAIMS.md).

## Check a record

Records are added, never changed or moved. Every file against the manifest, and every record against the lists of sums it carries:

```bash
git clone https://github.com/vault-genome/evidence && cd evidence
python3 tools/check.py
```

An audit log, with the auditor's verifier, which shares no code with the product:

```bash
pip install vaultgenome
R=runs/fleet-ring/three-clouds/ring/20261227T055351Z/custodian-1
vaultgenome-audit --audit $R/xcc-audit.db --audit-pubkey $R/audit-public-key.pem --audit-kid custodian-1-audit
```

A chip's report, with any verifier: the product's [conformance corpus](https://github.com/vault-genome/vaultgenome-core/tree/main/test/corpus/sev-snp) is made of AMD's reports from these records, each with what a verifier must read from it.

## Repeat a run

The kit that made `runs/<kit>/` is `scripts/hardware-test/<kit>/` in the product's repository, with what it needs, what it does and how long it takes.

## What is in place of what

The user's name on the computer a run was started from, that computer's address, and the numbers of the account at Amazon and of the subscription at Azure are not in the records. What stands in their place says what it was:

| In the record | What stood there |
| --- | --- |
| `~`, `(owner)`, `<scratch>`, `<repo>`, `(an account of whoever runs the kit)` | a user's name, or a folder on the computer the run was started from |
| `<runner>`, `<operator-address>` | that computer's address |
| `<account>`, `<redacted>`, `<subscription>` | the number of the account or of the subscription, or Amazon's identifier of a role or of its temporary key |
| `<parent-address>`, `<authority-address>` | the address of a machine of the run |
| `<redacted: the laptop ssh public key>` | the public key that opened the run's machines |
| `<PCR3 withheld: …>` | PCR3 of an enclave at Amazon: it measures the name of a role, and the account's number is in that |

No record holds a private key. The tokens in a run's configuration were made for that run and opened only its machines, which are gone.

## License

[AGPL-3.0-or-later](LICENSE), as the product.
