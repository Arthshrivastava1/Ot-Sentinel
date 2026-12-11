
import asyncio
import csv
import random
from datetime import datetime
from pathlib import Path

from pymodbus.simulator import DataType, SimData, SimDevice
from pymodbus.server import ModbusTcpServer

# ==========================================
# OT SENTINEL - PLC SIMULATOR
# Modbus TCP + CSV SENSOR LOGGER
# ==========================================

HOST = "127.0.0.1"
PORT = 5020
DEVICE_ID = 1
INTERVAL = 3

BASE_DIR = Path(__file__).resolve().parent
CSV_FILE = BASE_DIR / "sensor_data.csv"

HEADERS = [
    "Timestamp",
    "Temperature",
    "Pressure",
    "Motor_Status",
    "Alert"
]

# Current sensor state
sensor_state = {}


def initialize_csv():
    if not CSV_FILE.exists() or CSV_FILE.stat().st_size == 0:
        with open(CSV_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(HEADERS)


def generate_sensor_data():
    temperature = round(random.uniform(25, 85), 2)
    pressure = round(random.uniform(1, 10), 2)

    motor_status = random.choice(["RUNNING", "STOPPED"])

    temp_alert = temperature > 70
    pressure_alert = pressure > 8

    alerts = []

    if temp_alert:
        alerts.append("HIGH TEMPERATURE")

    if pressure_alert:
        alerts.append("HIGH PRESSURE")

    alert = " + ".join(alerts) if alerts else "NORMAL"

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    return {
        "timestamp": timestamp,
        "temperature": temperature,
        "pressure": pressure,
        "motor_status": motor_status,
        "alert": alert,
        "temp_alert": temp_alert,
        "pressure_alert": pressure_alert
    }


def update_modbus_register_values():
    return [
        int(round(sensor_state["temperature"] * 100)),
        int(round(sensor_state["pressure"] * 100)),
        1 if sensor_state["motor_status"] == "RUNNING" else 0,
        1 if sensor_state["temp_alert"] else 0,
        1 if sensor_state["pressure_alert"] else 0
    ]


async def modbus_action(
    function_code,
    start_address,
    address,
    count,
    current_registers,
    set_values
):
    # Update registers when a Modbus client reads them.
    if function_code == 3 and set_values is None:

        values = update_modbus_register_values()

        for i, value in enumerate(values):
            register_address = i

            index = register_address - start_address

            if 0 <= index < len(current_registers):
                current_registers[index] = value

    return None


def save_sensor_data():
    with open(CSV_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        writer.writerow([
            sensor_state["timestamp"],
            sensor_state["temperature"],
            sensor_state["pressure"],
            sensor_state["motor_status"],
            sensor_state["alert"]
        ])


async def sensor_loop():
    while True:
        sensor_state.update(generate_sensor_data())

        save_sensor_data()

        print("\n========== OT SENTINEL ==========")
        print("Timestamp:", sensor_state["timestamp"])
        print("Temperature:", sensor_state["temperature"], "°C")
        print("Pressure:", sensor_state["pressure"], "Bar")
        print("Motor:", sensor_state["motor_status"])
        print("Alert:", sensor_state["alert"])
        print("Modbus Registers:", update_modbus_register_values())
        print("================================")

        await asyncio.sleep(INTERVAL)


async def main():

    initialize_csv()

    # Initial sensor readings
    sensor_state.update(generate_sensor_data())

    # Five Holding Registers
    registers = SimData(
        address=0,
        count=5,
        values=[0, 0, 0, 0, 0],
        datatype=DataType.REGISTERS,
        readonly=True
    )

    # Modbus Device
    device = SimDevice(
        id=DEVICE_ID,
        simdata=[registers],
        action=modbus_action
    )

    # Modbus TCP Server
    server = ModbusTcpServer(
        context=device,
        address=(HOST, PORT)
    )

    logger_task = asyncio.create_task(sensor_loop())

    try:
        await server.serve_forever(background=True)

        print("\n================================")
        print("       OT SENTINEL ONLINE")
        print("================================")
        print("Modbus Server:", HOST)
        print("Port:", PORT)
        print("Device ID:", DEVICE_ID)
        print("CSV Logging: ENABLED")
        print("Sensor Interval:", INTERVAL, "seconds")
        print("Press CTRL+C to stop.")
        print("================================")

        await asyncio.Event().wait()

    finally:
        logger_task.cancel()

        await asyncio.gather(
            logger_task,
            return_exceptions=True
        )

        await server.shutdown()

        print("\nOT SENTINEL STOPPED")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nSimulator stopped by user.")
