import re

def arff_to_csv(arff_path, csv_path):
    data_section = False
    rows = []
    headers = []
    with open(arff_path, "r") as f:
        for line in f:
            line = line.strip()
            if line.lower().startswith("@attribute"):
                parts = line.split()
                headers.append(parts[1])
            elif line.lower().startswith("@data"):
                data_section = True
            elif data_section and line and not line.startswith("%"):
                rows.append(line)
    with open(csv_path, "w") as f:
        f.write(",".join(headers) + "\n")
        for row in rows:
            f.write(row + "\n")
    print("Done! Saved to " + csv_path + " — " + str(len(rows)) + " rows")

arff_to_csv(
    r"C:\threat-detection\dataset\KDDTrain+.arff",
    r"C:\threat-detection\dataset\KDDTrain+.csv"
)
arff_to_csv(
    r"C:\threat-detection\dataset\KDDTest+.arff",
    r"C:\threat-detection\dataset\KDDTest+.csv"
)