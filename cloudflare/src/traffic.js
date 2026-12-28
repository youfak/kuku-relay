const LIVE_MS = 5_000;
const QUIET_MS = 30_000;
const DAY = 86_400_000;

// 只计交给对端发送队列的 KRP 字节。状态仅供观测，不重试不确定的 RPC，
// 避免重复计数；异常重启或上报失败时可能少计，不用作计费或授权依据。
export class RoomTraffic {
  constructor(ctx, directory) {
    this.ctx = ctx;
    this.directory = directory;
  }

  up = 0;
  down = 0;
  next = 0;
  busy = false;
  recent = [];

  add(role, bytes) {
    if (!bytes) return;
    const now = Date.now();
    const day = Math.floor(now / DAY);
    if (this.day !== day) {
      this.day = day;
      this.up = this.down = this.next = 0;
      this.recent = [];
    }
    this.lastAt = now;
    // 只为近 10 秒保留实际发生时间，累计总量独立于速率窗口。
    const second = Math.floor(now / 1000);
    const i = second % 10;
    if (this.recent[i]?.second !== second) this.recent[i] = { second, up: 0, down: 0 };
    const direction = role === 'host' ? 'up' : 'down';
    this[direction] += bytes;
    this.recent[i][direction] += bytes;
    if (!this.busy && this.timer === undefined) this.#schedule();
  }

  #schedule() {
    // 首帧立即上报。持续传输时按窗口聚合，停止后最多再等 5 秒即发尾批，
    // 避免稀疏数据为一个 30 秒定时器持续唤醒整个房间。
    const delay = Math.min(this.next, this.lastAt + LIVE_MS) - Date.now();
    if (delay <= 0) return this.#flush();
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.#schedule();
    }, delay);
  }

  #flush() {
    const now = Date.now();
    const recent = this.recent.filter(b => b.second > Math.floor(now / 1000) - 10);
    const delta = { day: this.day, up: this.up, down: this.down, recent };
    this.recent = [];
    this.up = this.down = 0;
    this.busy = true;
    this.next = now + QUIET_MS;
    this.ctx.waitUntil(this.#report(delta, now));
  }

  async #report(delta, sentAt) {
    try {
      // 复用上报响应接收查看租约，没有独立状态轮询。
      const liveUntil = await this.directory.getByName('/admin').recordTraffic(delta);
      if (liveUntil > Date.now()) this.next = sentAt + LIVE_MS;
    } catch {
      // 管理面故障不能关闭中继，且每个房间最多保留一个待完成的 RPC。
    } finally {
      this.busy = false;
      if (this.up || this.down) this.#schedule();
    }
  }
}
