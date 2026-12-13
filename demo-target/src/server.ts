import { createApp } from './app';
import { initTracing, shutdownTracing } from './tracing';

initTracing();

const port = Number(process.env.PORT || 3000);
const app = createApp();

const server = app.listen(port, '0.0.0.0', () => {
  console.log(`northstar-demo-target listening on http://0.0.0.0:${port}`);
});

function handleShutdown(signal: string): void {
  console.log(`northstar-demo-target shutting down on ${signal}`);
  let exiting = false;
  const finish = async () => {
    if (exiting) return;
    exiting = true;
    await shutdownTracing();
    process.exit(0);
  };
  server.close(() => {
    void finish();
  });
  server.closeIdleConnections?.();
  setTimeout(() => {
    void finish();
  }, 3000).unref();
}

process.on('SIGTERM', () => handleShutdown('SIGTERM'));
process.on('SIGINT', () => handleShutdown('SIGINT'));
