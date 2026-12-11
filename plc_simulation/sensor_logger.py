
import csv
import time
import random
from datetime import datetime
from pathlib import Path

# OT SENTINEL - SENSOR DATA LOGGER

CSV_FILE = Path("sensor_data.csv")

# Create CSV file and header if it does not exist
if not CSV_FILE.exists():
    with open(CSV_FILE, "w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow([
            "Timestamp",
            "Temperature",
            "Pressure",
            "Motor_Status",
            "Alert"
        ])

print("====================================")
print("       OT SENTINEL LAB")
print("       SENSOR DATA LOGGER")
print("====================================")

try:
    while True:

        temperature = round(random.uniform(25, 85), 2)
        pressure = round(random.uniform(1, 10), 2)
        motor_status = random.choice(["RUNNING", "STOPPED"])

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        alert = "NORMAL"

        if temperature > 70:
            alert = "HIGH TEMPERATURE"

        if pressure > 8:
            alert = "HIGH PRESSURE"

        with open(CSV_FILE, "a", newline="") as file:
            writer = csv.writer(file)

            writer.writerow([
                timestamp,
                temperature,
                pressure,
                motor_status,
                alert
            ])

        print("------------------------------------")
        print("Timestamp:", timestamp)
        print("Temperature:", temperature, "°C")
        print("Pressure:", pressure, "Bar")
        print("Motor Status:", motor_status)
        print("Alert:", alert)
        print("Data saved to:", CSV_FILE)

        time.sleep(3)

except KeyboardInterrupt:
    print("\nOT SENTINEL LOGGER STOPPED.")
    print("Sensor data saved successfully.")
