

Tamarin Prover 1.12.0, Maude 3.5.1:
- executable: verified (17 steps)
- vehicle_agreement: verified (5 steps)
- rsu_agreement: verified (5 steps)
- vehicle_acceptance_unique: verified (8 steps)
- rsu_acceptance_unique: verified (8 steps)
- application_key_secrecy: verified (18 steps)
- reported processing time: 9.31 seconds (environment-specific, not a protocol performance measurement)
- final run had no wellformedness warning.

ProVerif 2.05:
- inj-event(VAccept(t,k)) ==> inj-event(RSign(t)): true
- inj-event(RAccept(t,k)) ==> inj-event(VSign(t)): true
- not (event(Secret(k)) && attacker(k)): true


## Reproduce

Install Tamarin Prover 1.12.0 with Maude 3.5.1, and ProVerif 2.05. Put their executables on PATH. From this folder run:

    bash run.sh

The script writes fresh outputs under rerun/ so the original run is preserved. Tamarin's step counts and runtime may vary by version/platform. 
Tool sources used:
- https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz
- https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip

ProVerif was compiled with OCaml 4.14.1. The supplied archive includes models and raw text outputs, not third-party executable binaries.
