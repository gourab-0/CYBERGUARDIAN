import csv
import random
from datetime import datetime, timedelta

def generate_logs(
    filename="ssh_logs.csv",
    num_logs=1000,
    attack_ratio=0.05,
    attacker_ip="103.27.14.89",
    attacker_event="Failed Login",
    attack_after_fraction=0.5,      # begin attacks after 50% of logs
    attack_interval_seconds=0.1,    # cadence during attack
    normal_interval_min=(1, 5),     # minutes between normal events (min,max)
    success_probability=0.7,        # probability of Successful Login in normal traffic
    seed=None,                      # set to an int for reproducibility
    overwrite=True                  # True => write header; False => append w/o header
):
    """
    Generates a CSV file with simulated SSH log data including optional
    brute-force bursts from a single attacker IP.

    Columns: timestamp, ip_address, event
    """

    if seed is not None:
        random.seed(seed)

    headers = ["timestamp", "ip_address", "event"]

    # Generate a stable pool of "internal" / normal IPs
    normal_ips = [f"192.168.1.{random.randint(10, 100)}" for _ in range(20)]

    mode = "w" if overwrite else "a"
    with open(filename, mode, newline="") as f:
        writer = csv.writer(f)

        # Write header only if overwriting
        if overwrite:
            writer.writerow(headers)

        start_time = datetime.now()
        attack_start_index = int(num_logs * attack_after_fraction)

        for i in range(num_logs):
            if (i > attack_start_index) and (random.random() < attack_ratio):
                # Brute-force: rapid failed attempts from a single IP
                current_time = start_time + timedelta(seconds=i * attack_interval_seconds)
                writer.writerow([
                    current_time.isoformat(),
                    attacker_ip,
                    attacker_event
                ])
            else:
                # Normal activity: slower cadence, mix of success/failure
                # Use a per-log random interval within the minutes range
                minutes = random.uniform(*normal_interval_min)
                current_time = start_time + timedelta(minutes=i * minutes)
                ip = random.choice(normal_ips)
                event = "Successful Login" if random.random() < success_probability else "Failed Login"
                writer.writerow([
                    current_time.isoformat(),
                    ip,
                    event
                ])

    print(f"Generated {num_logs} logs in '{filename}'")

if __name__ == "__main__":
    generate_logs()
