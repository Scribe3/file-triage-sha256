# File Triage and SHA-256 Hash Analysis

A Python tool designed to automate file triage and organise results for further cybersecurity investigation.

Developed for Scenario C: File Triage and Hash Analysis.

## Program Requirements

- Python 3
- No additional packages required
- Files to analyse
- Reference CSV for hash comparison

## What The Program Does

- Finds matching files in the selected folder.
- Loads and validates the reference CSV.
- Collects filenames, extensions, sizes and last modified dates.
- Calculates SHA-256 hashes.
- Classifies files as KNOWN, UNKNOWN or REFERENCE UNAVAILABLE.
- Identifies files with identical hashes.
- Displays results in the terminal.
- Saves the results to a CSV report.

## How to Setup The Program

- Download main.py.
- Place your sample files in the same folder.
- Include hashes_reference.csv if reference classification is needed.
- The reference CSV must contain sha256 and label columns.

The original teaching dataset is not included.

## When Running the Program

Open the terminal in the project folder.

Default folder and sample files:

python main.py

Alternative folder:

python main.py "C:\TestFolder" "*"

Specific file extension:

python main.py "C:\TestFolder" "*.txt"

## Error Handling

- Invalid folder paths
- Missing or invalid reference data
- Unreadable files
- No matching files
- Report export errors

## Output

The results are displayed in the terminal and saved to triage_report.csv in the selected folder. The report is overwritten each time a new report is successfully generated.

## Limitations of the Program

- Known files are not necessarily safe.
- Unknown files are not necessarily malicious.
- Small changes to a file can change its hash.
- Hashing cannot determine a file's behaviour.

The tool supports the initial stages of a cybersecurity investigation NOT an entire malware investigation.
