# miniOrange RADIUS Utility

## What this does
- Listens on UDP 1814 for RADIUS packets from AWS Directory Service
- Serves a web UI on HTTP 3000 to resolve and confirm DNS IPs from inside the VPC

## Requirements
- Node.js v14+ (no npm install needed - zero external dependencies)
- Must run on an EC2 instance inside the SAME VPC as your AWS Directory

## Run
  node server.js

## Ports (open in EC2 Security Group)
  UDP 1814  - RADIUS listener (AWS Directory sends auth requests here)
  TCP 3000  - Web UI

## Usage
1. Go to AWS Directory Service > Your Directory > Networking & Security
2. Copy the two DNS IPv4 addresses (e.g. 172.31.19.36 and 172.31.4.75)
3. Open http://<this-EC2-IP>:3000
4. Paste both IPs and click Search
5. If IPs are returned - this EC2 can reach the directory. Use this EC2's IP
   as the RADIUS server address in AWS Directory MFA configuration.
