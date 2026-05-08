#!/bin/bash
set -e

echo "======================================"
echo "  Agents Sleep Preventer Installer"
echo "======================================"
echo ""

# Copy app to Applications
echo "→ Copying app to /Applications..."
cp -R "$(dirname "$0")/AgentsSleepPreventer.app" /Applications/

# Copy CLI to /usr/local/bin. Use `install -m` instead of `cp` + `chmod`
# so the mode is set at create time — eliminates the brief race window
# where the file is on disk with the source's mode bits but not yet
# chmod'd. (L2 from the security review.)
echo "→ Installing CLI tool..."
sudo install -d -m 755 /usr/local/bin
sudo install -m 755 "/Applications/AgentsSleepPreventer.app/Contents/MacOS/asp" /usr/local/bin/asp
sudo install -m 755 "/Applications/AgentsSleepPreventer.app/Contents/MacOS/asp" /usr/local/bin/agents-sleep-preventer

# Run install
echo "→ Configuring Claude Code hooks..."
/usr/local/bin/asp install

# Open the app
echo "→ Launching app..."
open /Applications/AgentsSleepPreventer.app

echo ""
echo "✅ Installation complete!"
echo ""
echo "Restart Claude Code to activate sleep prevention."
echo ""
read -p "Press Enter to close..."
