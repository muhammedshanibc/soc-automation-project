# Count failed login attempts
failed_count = 0

with open("logs/raw/auth.log", "r") as file:
    for line in file:
        if "failed_login" in line:
            failed_count += 1

print(f"🚨 Total failed logins: {failed_count}")