"""Start the SOC backend:  python run.py   (config: config.json, or the file named in SOC_CONFIG)"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from soc.api import serve              # noqa: E402
from soc.agents import Orchestrator      # noqa: E402


def build_hub(cfg):
    if cfg.get('engine', 'langgraph') == 'langgraph':
        try:
            from soc.agents import LangGraphOrchestrator
            return LangGraphOrchestrator(cfg)
        except ImportError:
            pass
    return Orchestrator(cfg)


def main():
    path = os.environ.get('SOC_CONFIG') or os.path.join(HERE, 'config.json')
    with open(path, encoding='utf-8') as f:
        cfg = json.load(f)
    if not os.environ.get('SOC_ENGINE') is None:
        cfg['engine'] = os.environ['SOC_ENGINE']
    if not os.path.isabs(cfg.get('db', 'data/soc.db')):
        cfg['db'] = os.path.join(HERE, cfg.get('db', 'data/soc.db'))
    if os.environ.get('PORT'):
        cfg['port'] = int(os.environ['PORT'])
    if os.environ.get('BIND'):
        cfg['bind'] = os.environ['BIND']
    hub = build_hub(cfg)
    from soc.onboarding import Onboarding
    hub.onboarding = Onboarding(hub).restore_async()
    from soc.preventive import PreventiveSOC
    hub.prevent = PreventiveSOC(hub)
    hub.start()
    hub.prevent.start()
    from soc.netflow import NetworkMonitor
    hub.netmon = NetworkMonitor(hub).start()
    srv = serve(hub)
    print(f"SOC backend [{getattr(hub, 'engine', 'standard')}] on http://{cfg.get('bind', '127.0.0.1')}:{cfg['port']}  (demo: http://127.0.0.1:{cfg['port']}/demo)  (model {'on: ' + str(getattr(hub.llm, 'provider', 'llm')) + '/' + str(hub.llm.model) if hub.llm.enabled else 'off'}, "
          f"actions {'live' if cfg.get('execute') else 'dry-run'})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        hub.stop.set()
        hub.prevent.shutdown()


if __name__ == '__main__':
    main()
