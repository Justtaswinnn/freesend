#!/usr/bin/env node
/**
 * FreeSend CLI
 * Commands:
 *   freesend serve [--port 3000] [--host 0.0.0.0]
 *   freesend send <path...> [--text "..."] [--code XXXX-XXXX] [--server ws://...] [--multi] [--relay] [--no-qr]
 *   freesend receive <code-or-url> [--out ./downloads] [--server ws://...] [--relay] [--no-resume] [--yes]
 */

import { createFreeSendServer } from '../server/server.js';
import { sendCommand, receiveCommand } from './client.js';
import { formatBytes } from '../shared/protocol.js';

function printHelp() {
  console.log(`
FreeSend — Free E2EE P2P File & Text Transfer (Zero 1GB Limits)

Usage:
  freesend serve [options]
      --port <n>          Port to listen on (default: 3000)
      --host <addr>       Host to bind (default: 0.0.0.0)

  freesend send <file|folder...> [options]
      --text <str>        Send encrypted text message (with or without files)
      --code <code>       Custom join code (default: auto-generated)
      --server <ws-url>   Signaling & relay URL (default: ws://127.0.0.1:3000/ws)
      --multi             Allow up to 25 concurrent recipients
      --relay             Force unlimited E2EE relay (skip direct LAN TCP)
      --no-qr             Disable terminal QR code output

  freesend receive <code-or-url> [options]
      --out <dir>         Output directory (default: ./downloads)
      --server <ws-url>   Signaling & relay URL (default: ws://127.0.0.1:3000/ws)
      --relay             Force unlimited E2EE relay (skip direct LAN TCP)
      --no-resume         Start fresh instead of resuming .freesend-part files
      -y, --yes           Auto-accept incoming files without prompt
`);
}

function parseFlags(argv) {
  const positional = [];
  const flags = {};
  const boolFlags = new Set(['--relay', '--no-qr', '--multi', '--no-resume', '-y', '--yes', '-h', '--help']);
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (boolFlags.has(arg)) {
      flags[arg] = true;
    } else if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        if (i + 1 >= argv.length) {
          throw new Error(`Missing value for flag --${key}`);
        }
        flags[key] = argv[++i];
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function makeProgressPrinter() {
  let lastPrint = 0;
  return ({ totalSent, receivedTotal, totalBytes, file, speed }) => {
    const now = Date.now();
    const done = totalSent ?? receivedTotal ?? 0;
    if (now - lastPrint < 150 && done < totalBytes) return;
    lastPrint = now;
    const pct = totalBytes > 0 ? ((done / totalBytes) * 100).toFixed(1) : '100.0';
    process.stdout.write(`\r[${pct}%] ${formatBytes(done)} / ${formatBytes(totalBytes)} (${formatBytes(speed)}/s) - ${file}   `);
  };
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '-h' || cmd === '--help') {
    printHelp();
    process.exit(0);
  }

  const { positional, flags } = parseFlags(args.slice(1));
  if (flags['-h'] || flags['--help']) {
    printHelp();
    process.exit(0);
  }

  if (cmd === 'serve') {
    const port = Number(flags.port || process.env.PORT || 3000);
    const host = flags.host || process.env.HOST || '0.0.0.0';
    const srv = createFreeSendServer({ port, host });
    const addr = await srv.listen();
    const displayHost = addr.address === '0.0.0.0' ? '127.0.0.1' : addr.address;
    console.log(`FreeSend server running at http://${displayHost}:${addr.port}`);
    console.log(`WebSocket signaling & unlimited blind E2EE relay at ws://${displayHost}:${addr.port}/ws`);
    return;
  }

  if (cmd === 'send') {
    await sendCommand({
      paths: positional,
      text: flags.text || null,
      code: flags.code || null,
      serverUrl: flags.server || process.env.FREESEND_SERVER || 'ws://127.0.0.1:3000/ws',
      multiRecipient: Boolean(flags['--multi']),
      forceRelay: Boolean(flags['--relay']),
      showQr: !flags['--no-qr'],
      onProgress: makeProgressPrinter(),
    });
    return;
  }

  if (cmd === 'receive') {
    const target = positional[0];
    if (!target) {
      console.error('Error: missing join code or share URL');
      printHelp();
      process.exit(1);
    }
    await receiveCommand({
      codeOrUrl: target,
      outDir: flags.out || './downloads',
      serverUrl: flags.server || process.env.FREESEND_SERVER || null,
      forceRelay: Boolean(flags['--relay']),
      resume: !flags['--no-resume'],
      autoAccept: Boolean(flags['-y'] || flags['--yes']),
      onProgress: makeProgressPrinter(),
    });
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(`\nError: ${err.message}`);
  process.exit(1);
});
