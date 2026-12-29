import { spawn } from 'node:child_process';

const serverPort = process.env.PORT ?? '3001';
const webPort = process.env.WEB_PORT ?? '5173';
const devOrigin = process.env.HOPRADAR_DEV_ORIGIN ?? `http://127.0.0.1:${webPort}`;

const sharedEnv = {
  ...process.env,
  PORT: serverPort,
  WEB_PORT: webPort,
  HOPRADAR_DEV_ORIGIN: devOrigin,
};

function run(name, cmd, args) {
  const child = spawn(cmd, args, {
    stdio: 'inherit',
    env: sharedEnv,
    shell: false,
  });
  child.on('exit', (code, signal) => {
    if (signal) {
      console.log(`[${name}] exited via ${signal}`);
    } else if (code !== 0) {
      console.error(`[${name}] exited with code ${code}`);
    }
  });
  return child;
}

// Build @hop-radar/parser and apps/server once before watching
const prep = spawn('pnpm', ['--filter', '@hop-radar/parser', 'build'], {
  stdio: 'inherit',
  env: sharedEnv,
  shell: false,
});

prep.once('exit', (code) => {
  if (code !== 0) process.exit(code ?? 1);

  const serverBuild = spawn('pnpm', ['--filter', '@hop-radar/server', 'build'], {
    stdio: 'inherit',
    env: sharedEnv,
    shell: false,
  });

  serverBuild.once('exit', (bCode) => {
    if (bCode !== 0) process.exit(bCode ?? 1);

    const children = [
      run('server-tsc', 'pnpm', ['--filter', '@hop-radar/server', 'dev:build']),
      run('server', 'node', ['--watch', 'apps/server/dist/index.js']),
      run('web', 'pnpm', ['--filter', '@hop-radar/web', 'dev']),
    ];

    const shutdown = (sig) => {
      for (const c of children) {
        if (!c.killed) c.kill(sig);
      }
      setTimeout(() => process.exit(0), 250).unref();
    };

    process.once('SIGINT', () => shutdown('SIGINT'));
    process.once('SIGTERM', () => shutdown('SIGTERM'));
  });
});
