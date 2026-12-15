# Network Intrusion Detection System

A basic Python-based Network Intrusion Detection System (IDS) developed as a student project. It captures network packets using Scapy, checks IP traffic and applies simple rules to identify possible suspicious activity.

## Features

- Capture live network packets
- Read source and destination IP addresses
- Count packets from each source IP
- Detect possible TCP SYN port scanning
- Flag unusually high packet counts from one IP
- Display a traffic summary
- Save detected alerts to a text file

## Technologies Used

- Python 3
- Scapy
- Basic network packet analysis

## Project Structure

```text
NetworkIntrusionDetection/
├── logs/
│   └── alerts.txt
├── src/
│   └── intrusion_detection.py
├── requirements.txt
├── README.md
└── .gitignore
```

## Requirements

- Python 3.9 or later
- Scapy
- Administrator/root permission for live packet capture
- On Windows, Npcap must be installed

## Step 1: Download the project

Download or clone this repository and open the project folder in VS Code.

## Step 2: Create a virtual environment (recommended)

Windows PowerShell:

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, you can use Command Prompt:

```bat
venv\\Scripts\\activate.bat
```

## Step 3: Install the required library

```bash
pip install -r requirements.txt
```

## Step 4: Windows packet capture setup

If you are using Windows, install Npcap from its official website:

https://npcap.com/#download

During installation, keep the default options unless your system requires otherwise.

For live packet capture, open VS Code or your terminal as Administrator.

On Linux or macOS, packet capture may require running the terminal with elevated permissions.

## Step 5: Run the program

From the main project folder, run:

```bash
python src/intrusion_detection.py
```

The program captures up to 100 packets or stops after 15 seconds, whichever happens first.

## How the detection works

### 1. Possible port scanning

The program checks TCP SYN packets. If one source IP sends SYN packets to 10 or more different destination ports during the capture, it reports a possible port scan.

### 2. High packet count

If one source IP sends 40 or more captured IP packets during the capture, the program reports high traffic from that IP.

These are simple demonstration rules. They can produce false positives and do not prove that an attack is happening.

## Alert output

Detected alerts are displayed in the terminal and appended to:

```text
logs/alerts.txt
```

## Limitations

- Uses simple rule-based detection.
- Captures only a short sample of network traffic.
- Thresholds are fixed in the source code.
- Does not identify every type of network attack.
- Alerts may include normal traffic.
- It is an academic demonstration, not a production security tool.

## Future Improvements

- Add a graphical dashboard.
- Add more detection rules.
- Allow users to select a network interface.
- Read and analyse saved PCAP files.
- Add machine-learning-based traffic classification.

## Responsible Use

Only capture traffic on devices and networks that you own or have permission to monitor. Follow your institution's and network administrator's rules.

## Author

Add your name and details here.
