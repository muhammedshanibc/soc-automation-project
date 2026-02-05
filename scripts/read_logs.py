# Read log file line by line
print("📂 Reading auth.log...\\n")

with open("logs/raw/auth.log", "r") as file:
    for line in file:
        print(line.strip())  # strip() removes extra newlines