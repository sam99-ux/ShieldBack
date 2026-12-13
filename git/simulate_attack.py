import os
import sys
import time

def run_attack():
    # 1. Determine target watch directory
    if len(sys.argv) > 1:
        watch_dir = sys.argv[1]
    else:
        # Fallback to .env config
        watch_dir = r"C:\Users\HP\OneDrive\Desktop\TestFolder"
        env_path = r"C:\Users\HP\OneDrive\Desktop\Ransomware\agent\.env"
        if os.path.exists(env_path):
            with open(env_path, "r") as f:
                for line in f:
                    if line.startswith("WATCH_DIRECTORY="):
                        watch_dir = line.split("=", 1)[1].strip()
                        break
    
    print(f"Targeting monitored directory: {watch_dir}")
    if not os.path.exists(watch_dir):
        os.makedirs(watch_dir, exist_ok=True)
    
    print("\n--- Phase 1: Rapid file modifications (Behavioral Window trigger) ---")
    locked = False
    try:
        for i in range(10):
            file_path = os.path.join(watch_dir, f"test_file_{i}.txt")
            with open(file_path, "w") as f:
                f.write(f"This is a normal user file {i} containing some standard placeholder data.")
            print(f"Created file: {file_path}")
            time.sleep(0.1)  # Rapid writes to trigger threshold (5 events / 10 sec)
    except PermissionError:
        print("\n[SUCCESS] Permission denied! The agent locked the folder mid-attack.")
        locked = True
        
    if not locked:
        print("\n--- Phase 2: High-entropy file writing (Ransomware encryption trigger) ---")
        try:
            # Generate high entropy data (random bytes)
            random_bytes = os.urandom(1024 * 50)  # 50KB of pure random data
            file_path = os.path.join(watch_dir, "encrypted_sim.dat")
            print(f"Writing high-entropy file to: {file_path}")
            with open(file_path, "wb") as f:
                f.write(random_bytes)
            
            time.sleep(0.5)
            
            # Try to write another file to verify if the lockdown occurred
            verify_path = os.path.join(watch_dir, "verification_file.txt")
            with open(verify_path, "w") as f:
                f.write("verification")
            print("\n[WARNING] Folder was not locked down. (Encryption succeeded)")
        except PermissionError:
            print("\n[SUCCESS] Permission denied! The agent blocked the encryption process.")
            locked = True

    if locked:
        print("\n=== SYSTEM IS SECURED ===")
        print("1. Check the SOC dashboard (http://127.0.0.1:5000/) for real-time alert updates.")
        print("2. Try to manually delete or create a file in the folder (Access is Denied).")
        print("3. Check C:\\.ransom_recovery_vault for the pre-encrypted backup files.")
        print("4. Click the 'Unlock' button on the dashboard to remotely restore access.")
    else:
        print("\n[INFO] Simulation finished, but folder was not locked.")
        print("Please ensure the agent (main.py) is running and active on this folder.")

if __name__ == "__main__":
    run_attack()
