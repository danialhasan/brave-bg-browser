#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_DIR="${HOME}/.gemini/config/plugins/brave-bg-browser"
NODE_BIN="$(command -v node)"

if [ -z "$NODE_BIN" ]; then
  echo "Error: node not found in PATH." >&2
  exit 1
fi

echo "Building brave-bg-browser EffectTS server..."
pnpm --dir "$REPO_ROOT/server" install --frozen-lockfile
pnpm --dir "$REPO_ROOT/server" build

echo "Installing plugin files into $PLUGIN_DIR..."
mkdir -p "$PLUGIN_DIR/extension/icons" "$PLUGIN_DIR/server/src" "$PLUGIN_DIR/server/tests" "$PLUGIN_DIR/assets" "$PLUGIN_DIR/skills/brave-bg-browser" "$PLUGIN_DIR/rules"

cp "$REPO_ROOT/extension/manifest.json" "$REPO_ROOT/extension/background.js" "$REPO_ROOT/extension/popup.html" "$REPO_ROOT/extension/popup.js" "$PLUGIN_DIR/extension/"
cp -R "$REPO_ROOT/extension/icons/"* "$PLUGIN_DIR/extension/icons/"
cp "$REPO_ROOT/server/package.json" "$REPO_ROOT/server/pnpm-lock.yaml" "$REPO_ROOT/server/tsconfig.json" "$PLUGIN_DIR/server/"
cp -R "$REPO_ROOT/server/src/"* "$PLUGIN_DIR/server/src/"
cp -R "$REPO_ROOT/server/tests/"* "$PLUGIN_DIR/server/tests/"
cp -R "$REPO_ROOT/server/dist" "$PLUGIN_DIR/server/"
cp -R "$REPO_ROOT/assets/"* "$PLUGIN_DIR/assets/"
cp "$REPO_ROOT/skills/brave-bg-browser/SKILL.md" "$PLUGIN_DIR/skills/brave-bg-browser/"
cp "$REPO_ROOT/rules/AGENTS.md" "$PLUGIN_DIR/rules/"
cp "$REPO_ROOT/plugin.json" "$PLUGIN_DIR/"

pnpm --dir "$PLUGIN_DIR/server" install --prod --frozen-lockfile >/dev/null

cat > "$PLUGIN_DIR/mcp_config.json" <<EOF
{
  "mcpServers": {
    "brave-bg-browser": {
      "command": "${NODE_BIN}",
      "args": [
        "${PLUGIN_DIR}/server/dist/mcp-cli.js"
      ]
    }
  }
}
EOF

echo ""
echo "Installed to $PLUGIN_DIR."
echo "Next step in Brave (15 seconds):"
echo "  1. Open brave://extensions"
echo "  2. Enable Developer mode"
echo "  3. Click Load unpacked -> select $PLUGIN_DIR/extension"
