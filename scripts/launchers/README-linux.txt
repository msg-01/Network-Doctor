Network Doctor - run ./start.sh

1. Open a terminal in this folder and run:   ./start.sh
2. Enter your password if asked (needed to read connections, logs and the firewall).
3. Your browser opens. Press "Check my shared folder".
On a server with no screen, run it and open the printed address from another computer
with an SSH tunnel:   ssh -L 8080:127.0.0.1:<port> you@server   then browse http://127.0.0.1:8080/?t=...
