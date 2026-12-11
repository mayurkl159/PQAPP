# PQAPP


## Implemented protocol stages
1. Trusted Authority registration and pseudonym credential provisioning.
2. Hybrid key establishment using X25519 + ML-KEM-768.
3. ML-DSA-65 mutual authentication and session-key derivation.
4. ChaCha20-Poly1305 protected communication with replay rejection and pseudonym renewal.
5. Asynchronous SQLite outbox with a local hash-chained audit ledger.



## Dataset schema handling
The loader reads JSON, JSONL, and CSV recursively. It recognizes the InTAS fields observed in this dataset, including `sender_id`, `sender_alias`, `messageID`, `sendTime`, `rcvTime`, `spd`, `acl`, `hed`, `pos`, and `driversProfile`.



## Windows / Anaconda setup

```bat
conda create -n PQAPP python=3.11 -y
conda activate PQAPP
cd /d "pathname"
pip install -r requirements.txt
```

Place your existing dataset under:

```text
PQAPP  Dataset    InTAS_highway_2      train      test      validation```

Or keep the dataset where it currently is and pass its exact path to `--dataset`.

## Run

From the project root:

```bat
python run_experiment.py --dataset "Dataset\InTAS_highway_2" --vehicles 25 50 100 --max-records 5000
```

To run only a specific split, pass that split folder, for example:

```bat
python run_experiment.py --dataset "Dataset\InTAS_highway_2	rain" --vehicles 25 50 100 --max-records 5000
```

No `--synthetic` option exists. If the dataset path, sender IDs, or files are missing, the program stops with an error instead of substituting data.



## Interpretation

- Dataset-derived fields (sender identity, message ID, speed, acceleration, heading, timestamps, and available profile/position fields) come from InTAS.
- Cryptographic success, timing, ciphertext size, replay rejection, pseudonym renewal, and audit metrics are produced by running the protocol over those dataset records; they are not pre-existing InTAS labels.
- Timing values are software execution measurements on the host computer, not hardware energy measurements. Communication overhead is serialized protected-record size, not a complete radio-network measurement.
- The source data is not augmented with synthetic vehicles, fake receiver IDs, or generated traffic records.

## Reproducibility
Record Python and package versions, CPU/RAM, InTAS version, exact split path, maximum records, vehicle-count settings, and the command used.
