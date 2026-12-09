import { createApp } from './app';
import { initTracing } from './tracing';

initTracing();

const port = Number(process.env.PORT || 3000);
const app = createApp();

app.listen(port, '0.0.0.0', () => {
  console.log(`northstar-demo-target listening on http://0.0.0.0:${port}`);
});
