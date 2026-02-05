import re
import json
import pandas as pd # type: ignore

def parse_log_line(log_line):
    """Parse a single log line into structured data"""
    pattern = r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) ([\d.]+) (\w+) (\w+)'
    match = re.search(pattern, log_line)
    
    if match:
        return {
            "timestamp": match.group(1),
            "ip": match.group(2),
            "action": match.group(3),
            "username": match.group(4)
        }
    return None

def parse_log_file(input_file):
    """Parse entire log file and return list of parsed entries"""
    parsed_logs = []
    
    print(f"📂 Reading {input_file}...")
    
    with open(input_file, "r") as file:
        for line_number, line in enumerate(file, 1):
            parsed = parse_log_line(line)
            if parsed:
                parsed_logs.append(parsed)
            else:
                print(f"⚠️  Warning: Could not parse line {line_number}")
    
    print(f"✅ Parsed {len(parsed_logs)} log entries")
    return parsed_logs

def save_to_json(data, output_file):
    """Save parsed logs to JSON file"""
    with open(output_file, "w") as file:
        json.dump(data, file, indent=2)
    print(f"💾 Saved to {output_file}")

def save_to_csv(data, output_file):
    """Save parsed logs to CSV file"""
    df = pd.DataFrame(data)
    df.to_csv(output_file, index=False)
    print(f"💾 Saved to {output_file}")

# Main execution
if __name__ == "__main__":
    # Input and output files
    input_file = "logs/raw/auth.log"
    json_output = "logs/parsed/auth_parsed.json"
    csv_output = "logs/parsed/auth_parsed.csv"
    
    # Parse the log file
    parsed_data = parse_log_file(input_file)
    
    # Save in both formats
    save_to_json(parsed_data, json_output)
    save_to_csv(parsed_data, csv_output)
    
    print("🎉 Log parsing complete!")