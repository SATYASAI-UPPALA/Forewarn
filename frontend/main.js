import { html, ReactDOM } from './lib/html.js';
import { App } from './App.js';

const rootEl = document.getElementById('root');
ReactDOM.createRoot(rootEl).render(html`<${App} />`);
