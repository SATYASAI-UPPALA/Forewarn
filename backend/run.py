"""Start the SOC backend:  python run.py   (config: config.json, or the file named in SOC_CONFIG)"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from soc.api import serve              # noqa: E402
from soc.orchestrator import Orchestrator   # noqa: E402


def main():
    path = os.environ.get('SOC_CONFIG') or os.path.join(HERE, 'config.json')
    with open(path, encoding='utf-8') as f:
        cfg = json.load(f)
    if not os.path.isabs(cfg.get('db', 'data/soc.db')):
        cfg['db'] = os.path.join(HERE, cfg.get('db', 'data/soc.db'))
    if os.environ.get('PORT'):
        cfg['port'] = int(os.environ['PORT'])
    hub = Orchestrator(cfg)
    hub.start()
    srv = serve(hub)
    print(f"SOC backend on http://{cfg.get('bind', '127.0.0.1')}:{cfg['port']}  (model {'on' if hub.llm.enabled else 'off'}, "
          f"actions {'live' if cfg.get('execute') else 'dry-run'})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        hub.stop.set()


if __name__ == '__main__':
    main()
