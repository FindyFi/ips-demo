// pm2 process file: pm2 start ecosystem.config.cjs
// Settings and credentials are in .env (see .env.example), never in this file.
module.exports = {
  apps: [{
    name: 'IPS demo', // ips-demo.trustregistry.eu, IPS_ISSUER_PORT
    script: 'server.js',
    cwd: __dirname,
    node_args: '--env-file=.env',
    exec_mode: 'fork',
    instances: 1,
    // Give up instead of restarting forever if the settings are wrong.
    min_uptime: '10s',
    max_restarts: 5,
    restart_delay: 2000,
    max_memory_restart: '300M',
    // Without this, pm2's own monitoring code swallows errors at startup.
    pmx: false,
    time: true
  }]
}
