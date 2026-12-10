import { SupportedWireVersion, WireFrameEnvelope } from '../protocol/constants';
import { ArchiveScanResult } from '../wire/resyncScanner';

export type EvidenceClassification =
  | 'PRIMARY_ACCEPTED' | 'EXACT_WIRE_DUP' | 'CROSS_VERSION_EQUIV_DUP'
  | 'CONFLICTING_PAYLOAD_DUP' | 'UNISSUED_STUB_ANOMALY' | 'RECOVERY_WITNESS_ACCEPTED';

export type StubLifecycleStatus = 'ISSUED' | 'REDEEMED' | 'FROZEN_CONFLICT' | 'UNISSUED_ANOMALY';

export interface FrameEvidenceEntry {
  readonly sourceLabel: string;
  readonly frameIndex: number;
  readonly boothId: string;
  readonly recordSeq: number;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly frameVersion: SupportedWireVersion;
  readonly wasCompressed: boolean;
  readonly rawSha256: string;
  readonly logicalDigest: string;
  readonly classification: EvidenceClassification;
}

export interface StubLedgerEntry {
  readonly stubSerial: string;
  readonly status: StubLifecycleStatus;
  readonly issuedByBooth: string | null;
  readonly issuedAtSec: number | null;
  readonly seatZone: string | null;
  readonly redeemedByBooth: string | null;
  readonly redeemedPerkCode: string | null;
  readonly redeemedDiscountCents: number;
  readonly frozenConflictReason: string | null;
  readonly notes: readonly string[];
  readonly evidenceChain: readonly FrameEvidenceEntry[];
}

export interface CheckpointSealEntry {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly sealSerial: string;
  readonly sealedCount: number;
  readonly eventTimestampSec: number;
  readonly conflicted: boolean;
  readonly evidenceChain: readonly FrameEvidenceEntry[];
}

export interface ReconciliationSummary {
  readonly totalIngestedFrames: number;
  readonly primaryAcceptedFrames: number;
  readonly exactWireDuplicates: number;
  readonly crossVersionEquivDuplicates: number;
  readonly conflictingPayloadDuplicates: number;
  readonly unissuedStubAnomalies: number;
  readonly activeIssuedStubs: number;
  readonly confirmedRedeemedStubs: number;
  readonly frozenConflictStubs: number;
  readonly confirmedDiscountCents: number;
  readonly frozenConflictCents: number;
  readonly checkpointSealCount: number;
  readonly recoveryWitnessFrames: number;
}

export interface LedgerSnapshot {
  readonly summary: ReconciliationSummary;
  readonly stubs: readonly StubLedgerEntry[];
  readonly checkpoints: readonly CheckpointSealEntry[];
  readonly recoveryWitnesses: readonly FrameEvidenceEntry[];
}

interface MutableStubState {
  readonly stubSerial: string;
  status: StubLifecycleStatus;
  wasIssued: boolean;
  issuedByBooth: string | null;
  issuedAtSec: number | null;
  seatZone: string | null;
  redeemedByBooth: string | null;
  redeemedPerkCode: string | null;
  tentativeDiscountCents: number;
  frozenConflictReason: string | null;
  readonly notes: string[];
  readonly evidenceChain: FrameEvidenceEntry[];
}

interface SequenceHistoryState {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly firstStubSerial: string;
  readonly isCheckpoint: boolean;
  isRecoveryWitness: boolean;
  readonly logicalDigest: string;
  readonly seenRawHashes: Set<string>;
  hasConflict: boolean;
}

interface MutableCheckpointState {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly sealSerial: string;
  readonly sealedCount: number;
  readonly eventTimestampSec: number;
  conflicted: boolean;
  readonly evidenceChain: FrameEvidenceEntry[];
}

export class EvidenceLedger {
  private readonly sequenceTable = new Map<string, SequenceHistoryState>();
  private readonly stubTable = new Map<string, MutableStubState>();
  private readonly checkpointTable = new Map<string, MutableCheckpointState>();
  private readonly recoveryWitnessEvidence: FrameEvidenceEntry[] = [];

  private totalIngestedFrames = 0;
  private primaryAcceptedFrames = 0;
  private exactWireDuplicates = 0;
  private crossVersionEquivDuplicates = 0;
  private conflictingPayloadDuplicates = 0;
  private unissuedStubAnomalies = 0;
  private recoveryWitnessFrames = 0;

  private getOrCreateStub(stubSerial: string): MutableStubState {
    let entry = this.stubTable.get(stubSerial);
    if (!entry) {
      entry = {
        stubSerial, status: 'UNISSUED_ANOMALY', wasIssued: false, issuedByBooth: null,
        issuedAtSec: null, seatZone: null, redeemedByBooth: null, redeemedPerkCode: null,
        tentativeDiscountCents: 0, frozenConflictReason: null, notes: [], evidenceChain: [],
      };
      this.stubTable.set(stubSerial, entry);
    }
    return entry;
  }

  private freezeStub(stubSerial: string, reason: string, extraPotentialCents = 0): MutableStubState {
    const entry = this.getOrCreateStub(stubSerial);
    entry.status = 'FROZEN_CONFLICT';
    if (!entry.frozenConflictReason) entry.frozenConflictReason = reason;
    if (extraPotentialCents > entry.tentativeDiscountCents) entry.tentativeDiscountCents = extraPotentialCents;
    return entry;
  }

  private buildEvidence(envelope: WireFrameEnvelope, sourceLabel: string, classification: EvidenceClassification): FrameEvidenceEntry {
    return {
      sourceLabel, frameIndex: envelope.frameIndex, boothId: envelope.record.boothId,
      recordSeq: envelope.record.recordSeq, startOffset: envelope.startOffset, endOffset: envelope.endOffset,
      frameVersion: envelope.frameVersion, wasCompressed: envelope.wasCompressed,
      rawSha256: envelope.rawSha256, logicalDigest: envelope.logicalDigest, classification,
    };
  }

  public ingestEnvelope(envelope: WireFrameEnvelope, sourceLabel = 'default-spool'): EvidenceClassification {
    this.totalIngestedFrames += 1;
    const { record } = envelope;
    const seqKey = `${record.boothId}#${record.recordSeq}`;
    const existingSeq = this.sequenceTable.get(seqKey);

    if (existingSeq) {
      if (envelope.logicalDigest === existingSeq.logicalDigest && !existingSeq.hasConflict) {
        const isExactRaw = existingSeq.seenRawHashes.has(envelope.rawSha256);
        const classification: EvidenceClassification = isExactRaw ? 'EXACT_WIRE_DUP' : 'CROSS_VERSION_EQUIV_DUP';
        if (isExactRaw) this.exactWireDuplicates += 1;
        else {
          existingSeq.seenRawHashes.add(envelope.rawSha256);
          this.crossVersionEquivDuplicates += 1;
        }
        const evidence = this.buildEvidence(envelope, sourceLabel, classification);
        if (existingSeq.isRecoveryWitness) this.recoveryWitnessEvidence.push(evidence);
        else if (existingSeq.isCheckpoint) this.checkpointTable.get(seqKey)?.evidenceChain.push(evidence);
        else this.getOrCreateStub(record.stubSerial).evidenceChain.push(evidence);
        return classification;
      }

      existingSeq.hasConflict = true;
      this.conflictingPayloadDuplicates += 1;
      const evidence = this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP');
      if (existingSeq.isCheckpoint) {
        const cp = this.checkpointTable.get(seqKey);
        if (cp) {
          cp.conflicted = true;
          cp.evidenceChain.push(evidence);
        }
      } else {
        this.freezeStub(existingSeq.firstStubSerial, `服务台序号 ${seqKey} 出现载荷摘要不一致的篡改冲突帧`, record.discountCents ?? 0).evidenceChain.push(evidence);
      }

      if (!existingSeq.isCheckpoint && record.stubSerial !== existingSeq.firstStubSerial) {
        this.freezeStub(record.stubSerial, `服务台序号 ${seqKey} 跨票根号篡改关联冻结`, record.discountCents ?? 0).evidenceChain.push(evidence);
      } else if (existingSeq.isCheckpoint && record.operation !== 'CHECKPOINT_SEAL') {
        this.freezeStub(record.stubSerial, `封口序号 ${seqKey} 被篡改为普通票根业务帧`, record.discountCents ?? 0).evidenceChain.push(evidence);
      }
      return 'CONFLICTING_PAYLOAD_DUP';
    }

    const isCheckpoint = record.operation === 'CHECKPOINT_SEAL';
    const isRecoveryWitness = record.operation === 'RECOVERY_WITNESS';
    const seqState: SequenceHistoryState = {
      boothId: record.boothId, recordSeq: record.recordSeq, firstStubSerial: record.stubSerial,
      isCheckpoint, isRecoveryWitness, logicalDigest: envelope.logicalDigest,
      seenRawHashes: new Set([envelope.rawSha256]), hasConflict: false,
    };
    this.sequenceTable.set(seqKey, seqState);

    if (isRecoveryWitness) {
      this.recoveryWitnessFrames += 1;
      this.recoveryWitnessEvidence.push(
        this.buildEvidence(envelope, sourceLabel, 'RECOVERY_WITNESS_ACCEPTED'),
      );
      return 'RECOVERY_WITNESS_ACCEPTED';
    }

    if (isCheckpoint) {
      this.primaryAcceptedFrames += 1;
      this.checkpointTable.set(seqKey, {
        boothId: record.boothId, recordSeq: record.recordSeq, sealSerial: record.stubSerial,
        sealedCount: record.sealedCount ?? 1, eventTimestampSec: record.eventTimestampSec,
        conflicted: false, evidenceChain: [this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED')],
      });
      return 'PRIMARY_ACCEPTED';
    }

    const stub = this.getOrCreateStub(record.stubSerial);
    if (stub.status === 'FROZEN_CONFLICT') {
      seqState.hasConflict = true;
      this.conflictingPayloadDuplicates += 1;
      stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP'));
      return 'CONFLICTING_PAYLOAD_DUP';
    }

    if (record.operation === 'ISSUE_STUB') {
      if (stub.wasIssued || (stub.evidenceChain.length > 0 && stub.status === 'UNISSUED_ANOMALY')) {
        seqState.hasConflict = true;
        this.conflictingPayloadDuplicates += 1;
        const reason = stub.wasIssued
          ? `票根 ${record.stubSerial} 在不同序号重复发放冲突`
          : `票根 ${record.stubSerial} 在先出现未发放异常操作后迟到补发，进入冻结待核`;
        this.freezeStub(record.stubSerial, reason).evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP'));
        return 'CONFLICTING_PAYLOAD_DUP';
      }
      this.primaryAcceptedFrames += 1;
      stub.wasIssued = true;
      stub.status = 'ISSUED';
      stub.issuedByBooth = record.boothId;
      stub.issuedAtSec = record.eventTimestampSec;
      stub.seatZone = record.seatZone ?? null;
      if (record.noteText) stub.notes.push(record.noteText);
      stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED'));
      return 'PRIMARY_ACCEPTED';
    }

    if (!stub.wasIssued) {
      this.unissuedStubAnomalies += 1;
      stub.status = 'UNISSUED_ANOMALY';
      stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'UNISSUED_STUB_ANOMALY'));
      return 'UNISSUED_STUB_ANOMALY';
    }

    if (record.operation === 'REDEEM_PERK') {
      if (stub.status === 'REDEEMED') {
        seqState.hasConflict = true;
        this.conflictingPayloadDuplicates += 1;
        this.freezeStub(record.stubSerial, `票根 ${record.stubSerial} 发生跨帧或跨服务台二次核销冲突`, record.discountCents ?? 0)
          .evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'CONFLICTING_PAYLOAD_DUP'));
        return 'CONFLICTING_PAYLOAD_DUP';
      }
      this.primaryAcceptedFrames += 1;
      stub.status = 'REDEEMED';
      stub.redeemedByBooth = record.boothId;
      stub.redeemedPerkCode = record.perkCode ?? null;
      stub.tentativeDiscountCents = record.discountCents ?? 0;
      if (record.noteText) stub.notes.push(record.noteText);
      stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED'));
      return 'PRIMARY_ACCEPTED';
    }

    this.primaryAcceptedFrames += 1;
    if (record.noteText) stub.notes.push(record.noteText);
    stub.evidenceChain.push(this.buildEvidence(envelope, sourceLabel, 'PRIMARY_ACCEPTED'));
    return 'PRIMARY_ACCEPTED';
  }

  public ingestScanResult(scan: ArchiveScanResult, sourceLabel = 'default-spool'): LedgerSnapshot {
    for (const frame of scan.frames) this.ingestEnvelope(frame, sourceLabel);
    return this.snapshot();
  }

  public snapshot(): LedgerSnapshot {
    const stubs: StubLedgerEntry[] = [];
    let activeIssuedStubs = 0;
    let confirmedRedeemedStubs = 0;
    let frozenConflictStubs = 0;
    let confirmedDiscountCents = 0;
    let frozenConflictCents = 0;

    for (const serial of [...this.stubTable.keys()].sort()) {
      const state = this.stubTable.get(serial)!;
      if (state.status === 'ISSUED') activeIssuedStubs += 1;
      else if (state.status === 'REDEEMED') {
        confirmedRedeemedStubs += 1;
        confirmedDiscountCents += state.tentativeDiscountCents;
      } else if (state.status === 'FROZEN_CONFLICT') {
        frozenConflictStubs += 1;
        frozenConflictCents += state.tentativeDiscountCents;
      }
      stubs.push({
        stubSerial: state.stubSerial, status: state.status, issuedByBooth: state.issuedByBooth,
        issuedAtSec: state.issuedAtSec, seatZone: state.seatZone, redeemedByBooth: state.redeemedByBooth,
        redeemedPerkCode: state.redeemedPerkCode,
        redeemedDiscountCents: state.status === 'REDEEMED' ? state.tentativeDiscountCents : 0,
        frozenConflictReason: state.frozenConflictReason, notes: [...state.notes], evidenceChain: [...state.evidenceChain],
      });
    }

    const checkpoints: CheckpointSealEntry[] = [...this.checkpointTable.values()]
      .sort((a, b) => (a.boothId === b.boothId ? a.recordSeq - b.recordSeq : a.boothId.localeCompare(b.boothId)))
      .map((cp) => ({
        boothId: cp.boothId, recordSeq: cp.recordSeq, sealSerial: cp.sealSerial,
        sealedCount: cp.sealedCount, eventTimestampSec: cp.eventTimestampSec,
        conflicted: cp.conflicted, evidenceChain: [...cp.evidenceChain],
      }));

    return {
      summary: {
        totalIngestedFrames: this.totalIngestedFrames, primaryAcceptedFrames: this.primaryAcceptedFrames,
        exactWireDuplicates: this.exactWireDuplicates, crossVersionEquivDuplicates: this.crossVersionEquivDuplicates,
        conflictingPayloadDuplicates: this.conflictingPayloadDuplicates, unissuedStubAnomalies: this.unissuedStubAnomalies,
        activeIssuedStubs, confirmedRedeemedStubs, frozenConflictStubs,
        confirmedDiscountCents, frozenConflictCents, checkpointSealCount: checkpoints.length,
        recoveryWitnessFrames: this.recoveryWitnessFrames,
      },
      stubs,
      checkpoints,
      recoveryWitnesses: [...this.recoveryWitnessEvidence],
    };
  }
}

export function reconcileScannedFrames(scan: ArchiveScanResult, sourceLabel = 'default-spool'): LedgerSnapshot {
  return new EvidenceLedger().ingestScanResult(scan, sourceLabel);
}
