import subprocess
import os


def run_SQLmap():
  script_to_run = "SQLmap_scan.py"


  if not os.path.exists(script_to_run):
      print(f"Hiba: A '{script_to_run}' fájl nem található!")
      exit(1)

  command = ["python3", script_to_run, '-u "http://testphp.vulnweb.com/listproducts.php?cat=1"']

  print(f"🚀 Futtatás: {script_to_run}")
  result = subprocess.run(command, capture_output=True, text=True)

  print("✅ Kimenet:")
  print(result.stdout)

  if result.stderr:
      print("⚠️ Hibaüzenet:")
      print(result.stderr)

if __name__ == "__main__":
  run_SQLmap()