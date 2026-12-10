import { createHash } from 'node:crypto';
import { isTransportProvenanceTag, ScalarTlvEntry, StubRecord } from './constants';

const CRC16_TABLE = buildCrc16CcittTable();
const CRC32C_TABLE = buildCrc32cTable();

function buildCrc16CcittTable(): Uint16Array {
  const table = new Uint16Array(256);
  for (let i = 0; i < 256; i += 1) {
    let crc = (i << 8) & 0xffff;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc & 0x8000) !== 0 ? (((crc << 1) ^ 0x1021) & 0xffff) : ((crc << 1) & 0xffff);
    }
    table[i] = crc;
  }
  return table;
}

function buildCrc32cTable(): Uint32Array {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let crc = i;
    for (let bit = 0; bit < 8; bit += 1) {
      crc = (crc & 1) !== 0 ? ((crc >>> 1) ^ 0x82f63b78) : (crc >>> 1);
    }
    table[i] = crc >>> 0;
  }
  return table;
}

export function normalizeSliceBounds(length: number, start = 0, end = length): { readonly start: number; readonly end: number } {
  const clampedStart = Math.max(0, Math.min(length, Math.trunc(start)));
  const clampedEnd = Math.max(clampedStart, Math.min(length, Math.trunc(end)));
  return { start: clampedStart, end: clampedEnd };
}

export class Crc16Accumulator {
  private state = 0xffff;

  public update(source: Uint8Array, start = 0, end = source.byteLength): this {
    const bounds = normalizeSliceBounds(source.byteLength, start, end);
    let crc = this.state;
    for (let idx = bounds.start; idx < bounds.end; idx += 1) {
      crc = (((crc << 8) & 0xffff) ^ CRC16_TABLE[((crc >>> 8) ^ source[idx]!) & 0xff]!) & 0xffff;
    }
    this.state = crc;
    return this;
  }

  public digest(): number {
    return this.state & 0xffff;
  }

  public reset(): void {
    this.state = 0xffff;
  }
}

export class Crc32cAccumulator {
  private state = 0xffffffff;

  public update(source: Uint8Array, start = 0, end = source.byteLength): this {
    const bounds = normalizeSliceBounds(source.byteLength, start, end);
    let crc = this.state >>> 0;
    for (let idx = bounds.start; idx < bounds.end; idx += 1) {
      crc = (crc >>> 8) ^ CRC32C_TABLE[(crc ^ source[idx]!) & 0xff]!;
    }
    this.state = crc >>> 0;
    return this;
  }

  public digest(): number {
    return (this.state ^ 0xffffffff) >>> 0;
  }

  public reset(): void {
    this.state = 0xffffffff;
  }
}

export function crc16Ccitt(source: Uint8Array, start = 0, end = source.byteLength): number {
  return new Crc16Accumulator().update(source, start, end).digest();
}

export function crc32c(source: Uint8Array, start = 0, end = source.byteLength): number {
  return new Crc32cAccumulator().update(source, start, end).digest();
}

export function sha256Hex(source: Uint8Array, start = 0, end = source.byteLength): string {
  const bounds = normalizeSliceBounds(source.byteLength, start, end);
  return createHash('sha256').update(source.subarray(bounds.start, bounds.end)).digest('hex');
}

function serializeSemanticExtensions(extensions: readonly ScalarTlvEntry[] | undefined): string {
  if (!extensions || extensions.length === 0) return '';
  const semantic = extensions
    .filter((entry) => !isTransportProvenanceTag(entry.tag))
    .slice()
    .sort((left, right) => left.tag - right.tag);
  return semantic
    .map((item) => {
      if (item.data.kind === 'utf8') return `${item.tag}:u:${Buffer.from(item.data.value, 'utf8').toString('hex')}`;
      if (item.data.kind === 'uint32') return `${item.tag}:n:${item.data.value >>> 0}`;
      return `${item.tag}:b:${Buffer.from(item.data.value).toString('hex')}`;
    })
    .join('|');
}

export function canonicalLogicalRepresentation(record: StubRecord): string {
  const fields: readonly [string, string][] = [
    ['boothId', record.boothId],
    ['recordSeq', String(record.recordSeq >>> 0)],
    ['operation', record.operation],
    ['stubSerial', record.stubSerial],
    ['eventTimestampSec', String(record.eventTimestampSec >>> 0)],
    ['seatZone', record.seatZone ?? ''],
    ['perkCode', record.perkCode ?? ''],
    ['discountCents', record.discountCents !== undefined ? String(record.discountCents) : ''],
    ['noteText', record.noteText ?? ''],
    ['sealedCount', record.sealedCount !== undefined ? String(record.sealedCount) : ''],
    ['semanticExt', serializeSemanticExtensions(record.extensions)],
  ];
  return fields.map(([key, val]) => `${key}=${Buffer.from(val, 'utf8').toString('hex')}`).join('&');
}

export function canonicalLogicalDigest(record: StubRecord): string {
  return createHash('sha256').update(canonicalLogicalRepresentation(record), 'utf8').digest('hex');
}

export function hexSlicePreview(source: Uint8Array, start = 0, end = source.byteLength, maxPreviewBytes = 24): string {
  const bounds = normalizeSliceBounds(source.byteLength, start, end);
  if (bounds.end === bounds.start) return '';
  const previewEnd = Math.min(bounds.end, bounds.start + Math.max(1, maxPreviewBytes));
  const hex = Buffer.from(source.subarray(bounds.start, previewEnd)).toString('hex');
  return previewEnd < bounds.end ? `${hex}...(+${bounds.end - previewEnd}B)` : hex;
}
