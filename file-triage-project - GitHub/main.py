from datetime import datetime
from pathlib import Path
import hashlib
import csv
import sys


# FILE FINDING CODE - COLLECTS ALL SAMPLE FILES
def find_files(folder, pattern):
    files = []

    # the pattern decides which files count, so other folders dont need sample_ names
    for item in folder.glob(pattern):
        # skipping my own report and the reference csv so they never get triaged
        if item.is_file() and item.name not in ("triage_report.csv", "hashes_reference.csv"):
            files.append(item)

    return sorted(files)


# FILE INFO PART - GETS FILE SIZE, LAST MODIFIED DATE
def get_file_info(file):
    stats = file.stat()

    return {
        "name": file.name,
        "size": stats.st_size,
        "extension": file.suffix,
        "modified": datetime.fromtimestamp(stats.st_mtime)
    }


# HASHING PART - GIVES EACH FILE SHA256 HASH
def calculate_hash(file):
    sha256 = hashlib.sha256()

    # reading in chunks so i dont have to load the entire file into memory
    with open(file, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


# REFERENCE PART - LOADS THE KNOWN HASHES FROM THE CSV
def load_reference_hashes(filename):
    hashes = {}

    # reference file might be missing or unreadable
    try:
        with open(filename, "r", newline="", encoding="utf-8") as file:
            reader = csv.DictReader(file)

            # checking the headings before trying to read the rows
            if not reader.fieldnames or not {"sha256", "label"}.issubset(reader.fieldnames):
                raise ValueError("CSV must contain sha256 and label columns")

            # line 1 is the header so the data starts on line 2
            for line_number, row in enumerate(reader, start=2):
                file_hash = (row["sha256"] or "").strip().lower()
                label = (row["label"] or "").strip()

                # i want only valid sha256 values in the reference dictionary
                if len(file_hash) != 64 or any(c not in "0123456789abcdef" for c in file_hash):
                    print(f"WARNING: Skipping invalid reference hash on line {line_number}")
                    continue

                # a valid hash with a blank label still counts, it just gets a placeholder
                if not label:
                    print(f"WARNING: Empty label on line {line_number}")
                    label = "No label provided"

                hashes[file_hash] = label

    except (OSError, ValueError, csv.Error, UnicodeError) as error:
        print(f"WARNING: Could not load reference data: {error}")
        # returning None so main knows the reference failed to load
        return None

    # checking there are valid reference hashes to compare against
    if not hashes:
        print("WARNING: No valid reference hashes found")
        return None

    return hashes


# DUPLICATE PART - FINDS FILES WITH SAME HASH
def find_duplicates(results):
    hash_groups = {}

    # grouping files by their hashes instead of just comparing every individual filename
    for result in results:
        file_hash = result["sha256"]
        filename = result["name"]

        if file_hash not in hash_groups:
            hash_groups[file_hash] = []

        hash_groups[file_hash].append(filename)

    duplicates = {}

    # only keeping groups where more than one file shares the same hash
    for file_hash, filenames in hash_groups.items():
        if len(filenames) > 1:
            duplicates[file_hash] = filenames

    return duplicates


# REPORT PART - SAVES EVERYTHING INTO A CSV
def save_report(results, folder):
    report_file = folder / "triage_report.csv"

    # saving the results - saves me from reviewing them later
    with open(report_file, "w", newline="", encoding="utf-8") as file:
        fieldnames = [
            "name",
            "size",
            "extension",
            "modified",
            "sha256",
            "status",
            "label"
        ]

        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)

    return report_file


# MAIN PART - RUNS EVERYTHING TOGETHER
def main():

    # only a folder and a filename pattern can be accepted, both optional
    if len(sys.argv) > 3:
        print("Usage: python main.py [folder_path] [filename_pattern]")
        sys.exit(1)

    # FOLDER PART - LETS ME PICK A DIFFERENT FOLDER
    # i kept the project folder as the default so it still works without arguments
    if len(sys.argv) >= 2:
        folder = Path(sys.argv[1]).expanduser()
    else:
        folder = Path(__file__).parent

    # PATTERN PART - sample_* by default so the supplied dataset works as before
    # "*" analyses every file in the folder
    if len(sys.argv) == 3:
        pattern = sys.argv[2]
    else:
        pattern = "sample_*"

    # ERROR PART - CHECKS IF FOLDER EVEN EXISTS
    # checking the folder first instead of just letting the program crash later
    if not folder.is_dir():
        print(f"ERROR: Folder does not exist: {folder}")
        sys.exit(1)

    try:
        files = find_files(folder, pattern)
    except (OSError, ValueError) as error:
        print(f"ERROR: Cannot access folder: {error}")
        sys.exit(1)

    reference_file = folder / "hashes_reference.csv"
    reference_hashes = load_reference_hashes(reference_file)

    # i changed this so missing reference data isnt automatically called unknown
    # a broken csv counts as unavailable too, not just a missing one
    reference_available = reference_hashes is not None

    results = []

    print("FILE TRIAGE - INVENTORY")
    print("-----------------------")
    print(f"Analysing folder: {folder}")
    print(f"Filename pattern: {pattern}")

    # warning instead of silently writing an empty report
    if not files:
        print(f"WARNING: No files matching '{pattern}' found")

    for file in files:

        # FILE ERROR PART - LETS REST KEEP RUNNING
        # if one file fails, the rest still get analysed anyway
        try:
            info = get_file_info(file)
            file_hash = calculate_hash(file)
        except OSError as error:
            print(f"WARNING: Skipping {file.name}: {error}")
            continue

        # MATCHING PART - CHECKS IF FILE KNOWN OR UNKNOWN
        # matching the calculated hash against the reference dictionary
        if not reference_available:
            status = "REFERENCE UNAVAILABLE"
            label = "Reference CSV missing or invalid"
        elif file_hash in reference_hashes:
            status = "KNOWN"
            label = reference_hashes[file_hash]
        else:
            status = "UNKNOWN"
            label = "No reference match"

        # keeping everything together so i can export it later
        results.append({
            "name": info["name"],
            "size": info["size"],
            "extension": info["extension"],
            "modified": info["modified"],
            "sha256": file_hash,
            "status": status,
            "label": label
        })

        print(f"\nFile: {info['name']}")
        print(f"Size: {info['size']} bytes")
        print(f"Extension: {info['extension']}")
        print(f"Modified: {info['modified']}")
        print(f"SHA-256: {file_hash}")
        print(f"Status: {status}")
        print(f"Reference: {label}")

    print(f"\nFiles successfully analysed: {len(results)}")

    # DUPLICATE RESULTS PART - SHOWS MATCHING FILES
    duplicates = find_duplicates(results)

    print("\nDUPLICATE FILE ANALYSIS")
    print("-----------------------")

    if duplicates:
        for file_hash, filenames in duplicates.items():
            print(f"Matching SHA-256: {file_hash}")
            print(f"Duplicate files: {', '.join(filenames)}")
    else:
        print("No duplicate files found.")

    # FINAL REPORT PART - SAVES RESULTS
    try:
        report_file = save_report(results, folder)
        print(f"\nReport saved: {report_file}")
    except OSError as error:
        print(f"WARNING: Could not save report: {error}")


if __name__ == "__main__":
    main()