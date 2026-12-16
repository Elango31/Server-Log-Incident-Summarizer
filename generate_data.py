
import csv
import random
import os
from datetime import datetime, timedelta

os.makedirs("data", exist_ok=True)

services = ["auth", "payments", "search", "database"]

normal_messages = [
    "Request completed successfully",
    "User login successful",
    "Search completed",
    "Payment processed successfully",
    "Database query completed"
]

error_messages = [
    "Database connection failed",
    "Payment gateway timeout",
    "Authentication service unavailable",
    "Internal server error",
    "Connection pool exhausted",
    "Request processing failed"
]

warning_messages = [
    "Slow response detected",
    "High memory usage",
    "Retry attempt initiated"
]

rows = []

start_time = datetime(2026, 12, 15, 9, 0, 0)

for i in range(400):

    timestamp = start_time + timedelta(
        seconds=i * 45
    )

    service = random.choice(services)

    # Create a payment error spike in a time window
    if 120 <= i <= 180:
        service = "payments"
        level = "ERROR"
        status_code = random.choice([500, 502, 503])
        response_ms = random.randint(3000, 8000)
        message = "Payment gateway timeout"

    else:
        level = random.choices(
            ["INFO", "WARN", "ERROR"],
            weights=[70, 15, 15]
        )[0]

        if level == "INFO":
            status_code = 200
            response_ms = random.randint(50, 500)
            message = random.choice(normal_messages)

        elif level == "WARN":
            status_code = 200
            response_ms = random.randint(500, 2000)
            message = random.choice(warning_messages)

        else:
            status_code = random.choice([400, 401, 500, 502, 503])
            response_ms = random.randint(500, 5000)
            message = random.choice(error_messages)

    # Include fake sensitive values for masking tests
    if i == 10:
        message += " from 192.168.1.10"

    if i == 20:
        message += " user test@example.com"

    if i == 30:
        message += " token=FAKE_SECRET_12345"

    rows.append({
        "timestamp": timestamp.isoformat(),
        "service": service,
        "level": level,
        "status_code": status_code,
        "response_ms": response_ms,
        "message": message
    })

file_path = "data/server_logs.csv"

with open(file_path, "w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=[
            "timestamp",
            "service",
            "level",
            "status_code",
            "response_ms",
            "message"
        ]
    )

    writer.writeheader()
    writer.writerows(rows)

print("Success!")
print(f"Created {len(rows)} log records.")
print(f"File saved at: {file_path}")
