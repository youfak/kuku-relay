// 运行于客户端的诊断工具，不打入 Worker。只发送 STUN Binding，不读取中继密钥。
import { createSocket } from 'node:dgram';
import { randomBytes } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { capabilities } from './src/protocol.js';

const cookie = 0x2112a442;

export function mappedAddress(packet, request) {
  if (packet.length < 20 || packet.readUInt16BE(0) !== 0x0101 ||
      packet.readUInt16BE(2) !== packet.length - 20 || packet.length % 4 ||
      !packet.subarray(4, 20).equals(request.subarray(4, 20))) return;
  // 属性按四字节对齐。IPv6 掩码由 magic cookie 和 96 位事务 ID 拼接。
  for (let i = 20; i + 4 <= packet.length;) {
    const type = packet.readUInt16BE(i);
    const length = packet.readUInt16BE(i + 2);
    if (i + 4 + length > packet.length) return;
    if (type === 0x0020) {
      const family = packet[i + 5];
      if (!((family === 1 && length === 8) || (family === 2 && length === 20))) return;
      const port = packet.readUInt16BE(i + 6) ^ (cookie >>> 16);
      if (!port) return;
      const ip = Buffer.from(packet.subarray(i + 8, i + 4 + length));
      for (let j = 0; j < ip.length; j++) ip[j] ^= request[j + 4];
      if (family === 1) return ip.join('.') + ':' + port;
      const words = ip.toString('hex').match(/.{4}/g);
      return new URL('http://[' + words.join(':') + ']').hostname + ':' + port;
    }
    i += 4 + Math.ceil(length / 4) * 4;
  }
}

export function probe(host, port, type = 'udp4') {
  const socket = createSocket(type);
  const request = Buffer.alloc(20);
  request.writeUInt16BE(1);
  request.writeUInt32BE(cookie, 4);
  randomBytes(12).copy(request, 8);
  return new Promise((resolve, reject) => {
    const deadline = setTimeout(() => reject(new Error('STUN Binding 超时')), 4000);
    let retry;
    const send = () => socket.send(request, error => { if (error) reject(error); });
    socket.once('error', reject);
    socket.on('message', packet => {
      const addr = mappedAddress(packet, request);
      if (addr) resolve(addr);
    });
    socket.connect(port, host, error => {
      if (error) return reject(error);
      send();
      retry = setTimeout(send, 800);
    });
    socket.once('close', () => {
      clearTimeout(retry);
      clearTimeout(deadline);
    });
  }).finally(() => socket.close());
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [, host, port] = capabilities.stun_servers[0].split(':');
  try {
    const addr = await probe(host, Number(port), process.argv.includes('--ipv6') ? 'udp6' : 'udp4');
    console.log('STUN 映射（仅本次测试套接字）：' + addr);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
