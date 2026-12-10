"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DeterministicPrng = void 0;
exports.buildCraftedFrameWithValidCrcs = buildCraftedFrameWithValidCrcs;
exports.runAdversarialCampaign = runAdversarialCampaign;
const bitstream_1 = require("../protocol/bitstream");
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const evidenceLedger_1 = require("../reconcile/evidenceLedger");
const frameCodec_1 = require("../wire/frameCodec");
const resyncScanner_1 = require("../wire/resyncScanner");
const upgrader_1 = require("../wire/upgrader");
const ALL_VECTOR_KINDS = [
    'HEADER_LENGTH_BOMB', 'BITSTREAM_BACKREF_OOB', 'DECOY_STBF_GARBAGE_SPLICE',
    'CONTAINER_AND_PAYLOAD_BITFLIP', 'MID_FRAME_TRUNCATION', 'DUPLICATE_AND_TAMPER_INJECTION',
];
function rotl32(x, k) {
    return ((x << k) | (x >>> (32 - k))) >>> 0;
}
class DeterministicPrng {
    s0;
    s1;
    s2;
    s3;
    constructor(seed) {
        let state = seed >>> 0;
        const nextSplitMix = () => {
            state = (state + 0x9e3779b9) >>> 0;
            let z = Math.imul(state ^ (state >>> 16), 0x85ebca6b) >>> 0;
            z = Math.imul(z ^ (z >>> 13), 0xc2b2ae35) >>> 0;
            return (z ^ (z >>> 16)) >>> 0;
        };
        this.s0 = nextSplitMix();
        this.s1 = nextSplitMix();
        this.s2 = nextSplitMix();
        this.s3 = nextSplitMix();
        if ((this.s0 | this.s1 | this.s2 | this.s3) === 0)
            this.s0 = 1;
    }
    nextUint32() {
        const result = Math.imul(rotl32(Math.imul(this.s1, 5) >>> 0, 7), 9) >>> 0;
        const t = (this.s1 << 9) >>> 0;
        this.s2 = (this.s2 ^ this.s0) >>> 0;
        this.s3 = (this.s3 ^ this.s1) >>> 0;
        this.s1 = (this.s1 ^ this.s2) >>> 0;
        this.s0 = (this.s0 ^ this.s3) >>> 0;
        this.s2 = (this.s2 ^ t) >>> 0;
        this.s3 = rotl32(this.s3, 11);
        return result;
    }
    nextInt(maxExclusive) {
        return maxExclusive <= 1 ? 0 : this.nextUint32() % maxExclusive;
    }
    nextBytes(length) {
        const out = Buffer.alloc(length);
        for (let i = 0; i < length; i += 4) {
            const word = this.nextUint32();
            out[i] = word & 0xff;
            if (i + 1 < length)
                out[i + 1] = (word >>> 8) & 0xff;
            if (i + 2 < length)
                out[i + 2] = (word >>> 16) & 0xff;
            if (i + 3 < length)
                out[i + 3] = (word >>> 24) & 0xff;
        }
        return out;
    }
}
exports.DeterministicPrng = DeterministicPrng;
function buildCraftedFrameWithValidCrcs(bodyBytes, options) {
    const opAndFlags = constants_1.OPERATION_TO_CODE.ISSUE_STUB | ((options.compressed ?? true) ? constants_1.FRAME_FLAG_COMPRESSED : 0);
    const header = Buffer.alloc(constants_1.STBF_HEADER_BYTES);
    constants_1.STBF_MAGIC_BYTES.copy(header, 0);
    header.writeUInt8(options.frameVersion ?? 2, 4);
    header.writeUInt8(opAndFlags, 5);
    header.writeUInt32BE((options.recordSeq ?? 900) >>> 0, 6);
    header.writeUInt32BE((options.declaredCompressedLength ?? bodyBytes.byteLength) >>> 0, 10);
    header.writeUInt32BE((options.declaredUncompressedLength ?? 64) >>> 0, 14);
    header.writeUInt32BE((0, checksum_1.crc32c)(bodyBytes) >>> 0, 18);
    header.writeUInt16BE((0, checksum_1.crc16Ccitt)(header, 0, 22), 22);
    return Buffer.concat([header, Buffer.from(bodyBytes)]);
}
function craftAdversarialBitstreamBody(variant) {
    if (variant === 0) {
        const writer = new bitstream_1.BitWriter();
        writer.writeBits(constants_1.LZ_STREAM_MAGIC_BYTE, 8);
        writer.writeBoundedVarint(16);
        writer.writeBits(0, 2);
        writer.writeBoundedVarint(2);
        writer.writeBits(0x41, 8);
        writer.writeBits(0x42, 8);
        writer.writeBits(2, 2);
        writer.writeBoundedVarint(0);
        writer.writeBoundedVarint(6);
        return writer.finish();
    }
    if (variant === 1) {
        const writer = new bitstream_1.BitWriter();
        writer.writeBits(constants_1.LZ_STREAM_MAGIC_BYTE, 8);
        writer.writeBoundedVarint(24);
        writer.writeBits(0, 2);
        writer.writeBoundedVarint(3);
        writer.writeBits(0x53, 8);
        writer.writeBits(0x54, 8);
        writer.writeBits(0x42, 8);
        writer.writeBits(2, 2);
        writer.writeBoundedVarint(48);
        writer.writeBoundedVarint(8);
        return writer.finish();
    }
    if (variant === 2)
        return Buffer.from([constants_1.LZ_STREAM_MAGIC_BYTE, 0x80, 0x00, 0xc0]);
    return Buffer.from([constants_1.LZ_STREAM_MAGIC_BYTE, 0xff, 0xff, 0xff, 0xff, 0x7f]);
}
function defaultSeedRecords() {
    return [
        {
            boothId: 'BOOTH-PLAZA-E1', recordSeq: 1, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-20261210-1001', eventTimestampSec: 1_765_362_010,
            seatZone: 'SQUARE-SCREEN-A', noteText: '街区北侧观赛区领票',
        },
        {
            boothId: 'BOOTH-PLAZA-E1', recordSeq: 2, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-20261210-1001', eventTimestampSec: 1_765_363_200,
            perkCode: 'PERK-TEA-15OFF', discountCents: 1500,
        },
        {
            boothId: 'BOOTH-CINEMA-W2', recordSeq: 1, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-20261210-2001', eventTimestampSec: 1_765_362_300,
            seatZone: 'HALL-3-ROW-F',
        },
    ];
}
function runAdversarialCampaign(config) {
    const budget = (0, constants_1.resolveDecodeBudget)(config.budget);
    const prng = new DeterministicPrng(config.seed);
    const baseRecords = config.corpusRecords && config.corpusRecords.length > 0 ? config.corpusRecords : defaultSeedRecords();
    const vectorCounts = {
        HEADER_LENGTH_BOMB: 0, BITSTREAM_BACKREF_OOB: 0, DECOY_STBF_GARBAGE_SPLICE: 0,
        CONTAINER_AND_PAYLOAD_BITFLIP: 0, MID_FRAME_TRUNCATION: 0, DUPLICATE_AND_TAMPER_INJECTION: 0,
    };
    const violations = [];
    let totalResyncRecoveries = 0;
    let totalDecoysRejected = 0;
    let sentinelChecksAttempted = 0;
    let sentinelChecksPassed = 0;
    let maxObservedFrameBytes = 0;
    for (let iter = 0; iter < config.iterations; iter += 1) {
        const vectorKind = ALL_VECTOR_KINDS[iter % ALL_VECTOR_KINDS.length];
        vectorCounts[vectorKind] += 1;
        const sentinelSerial = `STUB-SENTINEL-${config.seed >>> 0}-${iter}`;
        const sentinelRecord = {
            boothId: 'BOOTH-SENTINEL-Z9', recordSeq: 10_000 + iter, operation: 'ISSUE_STUB',
            stubSerial: sentinelSerial, eventTimestampSec: 1_765_370_000 + iter, seatZone: 'SENTINEL-ZONE',
        };
        const containerHeader = (0, frameCodec_1.encodeContainerHeader)({ containerVersion: iter % 2 === 0 ? 1 : 2, venueEpoch: 12 });
        const prefixFrames = baseRecords.map((rec, idx) => (0, frameCodec_1.encodeRecordFrame)(rec, { frameVersion: (idx + iter) % 2 === 0 ? 1 : 2, compress: (idx + iter) % 3 !== 0, budget }));
        const sentinelFrame = (0, frameCodec_1.encodeRecordFrame)(sentinelRecord, { frameVersion: 2, compress: true, budget });
        let mutatedStream;
        let expectSentinelRecovered = true;
        if (vectorKind === 'HEADER_LENGTH_BOMB') {
            const tinyBody = prng.nextBytes(20);
            const bombMode = prng.nextInt(3);
            const bombFrame = bombMode === 0
                ? buildCraftedFrameWithValidCrcs(tinyBody, { declaredCompressedLength: budget.maxFrameCompressedBytes + 2048, declaredUncompressedLength: 128 })
                : bombMode === 1
                    ? buildCraftedFrameWithValidCrcs(tinyBody, { declaredCompressedLength: tinyBody.byteLength, declaredUncompressedLength: budget.maxFrameUncompressedBytes + 4096 })
                    : buildCraftedFrameWithValidCrcs(tinyBody, {
                        declaredCompressedLength: tinyBody.byteLength,
                        declaredUncompressedLength: tinyBody.byteLength * (budget.maxExpansionRatio + 4) + budget.expansionGraceBytes,
                    });
            mutatedStream = Buffer.concat([containerHeader, ...prefixFrames, bombFrame, sentinelFrame]);
        }
        else if (vectorKind === 'BITSTREAM_BACKREF_OOB') {
            const badBody = craftAdversarialBitstreamBody(prng.nextInt(4));
            const badFrame = buildCraftedFrameWithValidCrcs(badBody, { compressed: true, declaredCompressedLength: badBody.byteLength, declaredUncompressedLength: 32 });
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], badFrame, ...prefixFrames.slice(1), sentinelFrame]);
        }
        else if (vectorKind === 'DECOY_STBF_GARBAGE_SPLICE') {
            const noise = prng.nextBytes(32 + prng.nextInt(96));
            constants_1.STBF_MAGIC_BYTES.copy(noise, 4);
            const decoyWithHeaderCrc = buildCraftedFrameWithValidCrcs(prng.nextBytes(18), {
                declaredCompressedLength: 18, declaredUncompressedLength: 18, compressed: false,
            });
            decoyWithHeaderCrc[constants_1.STBF_HEADER_BYTES + 2] = (decoyWithHeaderCrc[constants_1.STBF_HEADER_BYTES + 2] ^ 0xff) & 0xff;
            mutatedStream = Buffer.concat([containerHeader, prefixFrames[0], noise, decoyWithHeaderCrc, ...prefixFrames.slice(1), sentinelFrame]);
        }
        else if (vectorKind === 'CONTAINER_AND_PAYLOAD_BITFLIP') {
            const badContainer = Buffer.from(containerHeader);
            badContainer[prng.nextInt(constants_1.SVAR_HEADER_BYTES)] ^= 1 << prng.nextInt(8);
            const damagedMiddle = Buffer.from(prefixFrames[1] ?? prefixFrames[0]);
            const flipPos = constants_1.STBF_HEADER_BYTES + prng.nextInt(Math.max(1, damagedMiddle.byteLength - constants_1.STBF_HEADER_BYTES));
            if (flipPos < damagedMiddle.byteLength)
                damagedMiddle[flipPos] ^= 0x5a;
            mutatedStream = Buffer.concat([badContainer, prefixFrames[0], damagedMiddle, sentinelFrame]);
        }
        else if (vectorKind === 'MID_FRAME_TRUNCATION') {
            expectSentinelRecovered = false;
            const full = Buffer.concat([containerHeader, ...prefixFrames, sentinelFrame]);
            const cutAt = constants_1.SVAR_HEADER_BYTES + prefixFrames[0].byteLength + 4 + prng.nextInt(Math.max(1, sentinelFrame.byteLength - 5));
            mutatedStream = full.subarray(0, Math.min(full.byteLength - 1, cutAt));
        }
        else {
            const exactDup = Buffer.from(prefixFrames[0]);
            const v2Equiv = (0, frameCodec_1.encodeRecordFrame)(baseRecords[0], { frameVersion: 2, compress: true, budget });
            const tamperedRedeem = (0, frameCodec_1.encodeRecordFrame)({
                boothId: baseRecords[1].boothId, recordSeq: baseRecords[1].recordSeq, operation: 'REDEEM_PERK',
                stubSerial: baseRecords[1].stubSerial, eventTimestampSec: baseRecords[1].eventTimestampSec,
                perkCode: 'PERK-FORGED-MAX', discountCents: 99_900,
            }, { frameVersion: 2, compress: true, budget });
            mutatedStream = Buffer.concat([containerHeader, ...prefixFrames, exactDup, v2Equiv, tamperedRedeem, sentinelFrame]);
        }
        try {
            const scan = (0, resyncScanner_1.scanArchiveStream)(mutatedStream, { resyncOnCorruption: true, budget });
            totalResyncRecoveries += scan.resyncCount;
            totalDecoysRejected += scan.decoyCandidatesRejected;
            for (const frame of scan.frames) {
                const rawLen = frame.endOffset - frame.startOffset;
                if (rawLen > maxObservedFrameBytes)
                    maxObservedFrameBytes = rawLen;
                if (rawLen > budget.maxFrameCompressedBytes + constants_1.STBF_HEADER_BYTES) {
                    violations.push({ iteration: iter, vectorKind, reason: `单帧原始长度 ${rawLen} 超出预算上限` });
                }
            }
            if (expectSentinelRecovered) {
                sentinelChecksAttempted += 1;
                if (scan.frames.some((f) => f.record.stubSerial === sentinelSerial))
                    sentinelChecksPassed += 1;
                else
                    violations.push({ iteration: iter, vectorKind, reason: `未能恢复尾随哨兵帧 ${sentinelSerial}` });
            }
            const upgraded = (0, upgrader_1.upgradeArchiveToV2)(mutatedStream, { allowBypassCorruptSpans: true, budget });
            if (!upgraded.manifest.logicalEquivalenceVerified) {
                violations.push({ iteration: iter, vectorKind, reason: '升级归档未能保持逻辑摘要等价' });
            }
            const snapshot = new evidenceLedger_1.EvidenceLedger().ingestScanResult(scan, `fuzz-iter-${iter}`);
            if (vectorKind === 'DUPLICATE_AND_TAMPER_INJECTION' && snapshot.summary.frozenConflictStubs < 1) {
                violations.push({ iteration: iter, vectorKind, reason: '篡改重放注入未触发冲突票根冻结' });
            }
        }
        catch (err) {
            violations.push({ iteration: iter, vectorKind, reason: `未捕获异常: ${err instanceof Error ? err.message : String(err)}` });
        }
    }
    return {
        seed: config.seed >>> 0, iterations: config.iterations, vectorCounts,
        totalResyncRecoveries, totalDecoysRejected, sentinelChecksAttempted,
        sentinelChecksPassed, maxObservedFrameBytes,
        allInvariantsHeld: violations.length === 0, violations,
    };
}
