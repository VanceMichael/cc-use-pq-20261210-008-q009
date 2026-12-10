import { canonicalLogicalDigest, sha256Hex } from '../protocol/checksum';
import {
  DecodeBudget, DecodeErrorCode, resolveDecodeBudget, ScalarTlvEntry, StubRecord,
  TLV_TAG_SOURCE_OFFSET, TLV_TAG_UPGRADED_FROM_V1, WireCodecError, WireFrameEnvelope,
} from '../protocol/constants';
import { encodeArchive } from './frameCodec';
import { ArchiveScanResult, scanArchiveStream } from './resyncScanner';

export interface BypassedSpanEntry {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly skippedBytes: number;
  readonly errorCode: DecodeErrorCode;
  readonly rawSpanSha256: string;
  readonly resynced: boolean;
}

export interface BypassCorruptionManifest {
  readonly sourceArchiveSha256: string;
  readonly upgradedArchiveSha256: string;
  readonly sourceContainerVersion: 1 | 2 | null;
  readonly targetContainerVersion: 2;
  readonly v1FramesUpgraded: number;
  readonly v2FramesRetained: number;
  readonly totalOutputFrames: number;
  readonly totalBypassedBytes: number;
  readonly logicalEquivalenceVerified: boolean;
  readonly bypassedSpans: readonly BypassedSpanEntry[];
}

export interface UpgradeArchiveOptions {
  readonly allowBypassCorruptSpans?: boolean;
  readonly attachProvenanceTlv?: boolean;
  readonly compress?: boolean;
  readonly venueEpochOverride?: number;
  readonly createdAtSecOverride?: number;
  readonly budget?: Partial<DecodeBudget>;
}

export interface ArchiveUpgradeResult {
  readonly upgradedBuffer: Buffer;
  readonly sourceScan: ArchiveScanResult;
  readonly verifiedOutputScan: ArchiveScanResult;
  readonly manifest: BypassCorruptionManifest;
}

function mergeUpgradeProvenanceExtensions(
  envelope: WireFrameEnvelope,
  attachProvenanceTlv: boolean,
  budget: DecodeBudget,
): readonly ScalarTlvEntry[] | undefined {
  const existing = envelope.record.extensions ? [...envelope.record.extensions] : [];
  if (!attachProvenanceTlv || envelope.frameVersion !== 1) {
    return existing.length > 0 ? existing : undefined;
  }
  const existingTags = new Set(existing.map((item) => item.tag));
  if (!existingTags.has(TLV_TAG_UPGRADED_FROM_V1) && existing.length < budget.maxTlvCount) {
    existing.push({ tag: TLV_TAG_UPGRADED_FROM_V1, data: { kind: 'uint32', value: 1 } });
    existingTags.add(TLV_TAG_UPGRADED_FROM_V1);
  }
  if (!existingTags.has(TLV_TAG_SOURCE_OFFSET) && existing.length < budget.maxTlvCount && envelope.startOffset <= 0xffffffff) {
    existing.push({ tag: TLV_TAG_SOURCE_OFFSET, data: { kind: 'uint32', value: envelope.startOffset >>> 0 } });
  }
  return existing.length > 0 ? existing : undefined;
}

function toUpgradedV2Record(envelope: WireFrameEnvelope, attachProvenanceTlv: boolean, budget: DecodeBudget): StubRecord {
  const mergedExtensions = mergeUpgradeProvenanceExtensions(envelope, attachProvenanceTlv, budget);
  const base = envelope.record;
  const candidate: StubRecord = {
    boothId: base.boothId,
    recordSeq: base.recordSeq,
    operation: base.operation,
    stubSerial: base.stubSerial,
    eventTimestampSec: base.eventTimestampSec,
    ...(base.seatZone !== undefined ? { seatZone: base.seatZone } : {}),
    ...(base.perkCode !== undefined ? { perkCode: base.perkCode } : {}),
    ...(base.discountCents !== undefined ? { discountCents: base.discountCents } : {}),
    ...(base.noteText !== undefined ? { noteText: base.noteText } : {}),
    ...(base.sealedCount !== undefined ? { sealedCount: base.sealedCount } : {}),
    ...(mergedExtensions !== undefined ? { extensions: mergedExtensions } : {}),
  };
  if (canonicalLogicalDigest(candidate) !== envelope.logicalDigest) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `帧 #${envelope.frameIndex} 升级后逻辑摘要不一致`, envelope.startOffset);
  }
  return candidate;
}

export function upgradeArchiveToV2(input: Uint8Array, options?: UpgradeArchiveOptions): ArchiveUpgradeResult {
  const budget = resolveDecodeBudget(options?.budget);
  const allowBypass = options?.allowBypassCorruptSpans ?? true;
  const attachProvenanceTlv = options?.attachProvenanceTlv ?? true;
  const compress = options?.compress ?? true;

  const sourceScan = scanArchiveStream(input, { resyncOnCorruption: allowBypass, budget });
  if (!allowBypass && !sourceScan.isClean) {
    const firstFault = sourceScan.corruptSpans[0];
    throw new WireCodecError(
      firstFault ? firstFault.primaryErrorCode : 'CONTAINER_BAD_MAGIC',
      '严格升级模式下输入归档存在损坏区间，拒绝旁路升级',
      firstFault ? firstFault.startOffset : 0,
    );
  }

  let v1FramesUpgraded = 0;
  let v2FramesRetained = 0;
  const upgradedRecords: StubRecord[] = [];
  for (const frame of sourceScan.frames) {
    if (frame.frameVersion === 1) v1FramesUpgraded += 1;
    else v2FramesRetained += 1;
    upgradedRecords.push(toUpgradedV2Record(frame, attachProvenanceTlv, budget));
  }

  const upgradedBuffer = encodeArchive(upgradedRecords, {
    containerVersion: 2,
    frameVersion: 2,
    compress,
    venueEpoch: options?.venueEpochOverride ?? sourceScan.containerHeader?.venueEpoch ?? 1,
    createdAtSec: options?.createdAtSecOverride ?? sourceScan.containerHeader?.createdAtSec ?? 1_765_360_000,
    budget,
  });

  const verifiedOutputScan = scanArchiveStream(upgradedBuffer, { resyncOnCorruption: false, budget });
  if (!verifiedOutputScan.isClean || verifiedOutputScan.frames.length !== sourceScan.frames.length) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '升级产物自检失败：输出 v2 容器未能无损通过干净重扫');
  }

  for (let i = 0; i < sourceScan.frames.length; i += 1) {
    const outFrame = verifiedOutputScan.frames[i]!;
    if (outFrame.frameVersion !== 2 || outFrame.logicalDigest !== sourceScan.frames[i]!.logicalDigest) {
      throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `升级产物第 ${i} 帧逻辑摘要与源帧不匹配`, outFrame.startOffset);
    }
  }

  const bypassedSpans: BypassedSpanEntry[] = sourceScan.corruptSpans.map((span) => ({
    startOffset: span.startOffset,
    endOffset: span.endOffset,
    skippedBytes: span.skippedBytes,
    errorCode: span.primaryErrorCode,
    rawSpanSha256: span.rawSpanSha256,
    resynced: span.resynced,
  }));

  return {
    upgradedBuffer,
    sourceScan,
    verifiedOutputScan,
    manifest: {
      sourceArchiveSha256: sourceScan.archiveSha256,
      upgradedArchiveSha256: sha256Hex(upgradedBuffer),
      sourceContainerVersion: sourceScan.containerHeader?.containerVersion ?? null,
      targetContainerVersion: 2,
      v1FramesUpgraded,
      v2FramesRetained,
      totalOutputFrames: verifiedOutputScan.frames.length,
      totalBypassedBytes: bypassedSpans.reduce((acc, item) => acc + item.skippedBytes, 0),
      logicalEquivalenceVerified: true,
      bypassedSpans,
    },
  };
}
