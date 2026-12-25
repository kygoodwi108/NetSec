#!/usr/bin/env bash
set -Eeuo pipefail
browser="$(command -v google-chrome || command -v chromium || command -v chromium-browser)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
python3 - "$tmp" <<'PY'
from pathlib import Path
import re,sys
root=Path.cwd()
tmp=Path(sys.argv[1])
style='\n'.join(re.findall(r'<style[^>]*>([\s\S]*?)</style>',(root/'app/index.html').read_text()))
style+='\n'+(root/'app/mobile.css').read_text()+'\n'+(root/'app/command-centre.css').read_text()
script=(root/'app/netsec-workspace.js').read_text()+'\n'+(root/'app/netsec-broken-arrow.js').read_text()
fixture=(root/'tests/fixtures/workspace-browser.js').read_text()
(tmp/'workspace.html').write_text('<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><style>'+style+'</style><main><section id="hub-tab-command" class="hub-tab"><button class="hub-ip-button">192.0.2.5</button></section>'+''.join('<section hidden class="hub-tab" id="hub-tab-'+t+'"></section>' for t in ['health','services','defense','investigate','jimmy','intel'])+'</main><script>'+fixture+'</script><script>'+script+'</script>')
(tmp/'index.html').write_text('''<!doctype html><body><pre id="result">PENDING</pre><iframe id="phone" width="375" height="820" src="workspace.html"></iframe><iframe id="desktop" width="1200" height="900" src="workspace.html"></iframe><script>const states={};window.addEventListener('message',e=>{if(e.source===document.getElementById('phone').contentWindow)states.phone=e.data;else if(e.source===document.getElementById('desktop').contentWindow)states.desktop=e.data;document.getElementById('result').textContent=JSON.stringify(states);if(states.phone==='PASS'&&states.desktop==='PASS')document.getElementById('result').textContent='WORKSPACE_BROWSER_PASS';});</script>''')
PY
"$browser" --headless --no-sandbox --disable-gpu --disable-dev-shm-usage --allow-file-access-from-files --window-size=1440,1000 --virtual-time-budget=5000 --dump-dom "file://$tmp/index.html" > "$tmp/result.html" 2> "$tmp/browser.log" || { cat "$tmp/browser.log"; exit 1; }
if ! grep -q '<pre id="result">WORKSPACE_BROWSER_PASS</pre>' "$tmp/result.html"; then
 cat "$tmp/result.html" "$tmp/browser.log"; exit 1
fi
echo 'Source drawer browser smoke PASS (375px mobile and 1200px desktop; containment status, independent red status, IP selection, assessment, pagination, close)'
