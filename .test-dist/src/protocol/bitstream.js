"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.BitReader = exports.BitWriter = void 0;
exports.compressLzRle = compressLzRle;
exports.decompressLzRle = decompressLzRle;
const constants_1 = require("./constants");
const TOKEN_LITERAL_RUN = 0;
const TOKEN_RLE_BYTE = 1;
const TOKEN_WINDOW_MATCH = 2;
const TOKEN_END_OF_STREAM = 3;
class BitWriter {
    chunks = [];
    currentByte = 0;
    bitIndex = 0;
    get totalBitsWritten() {
        return this.chunks.length * 8 + this.bitIndex;
    }
    writeBit(bit) {
        this.currentByte |= (bit & 1) << (7 - this.bitIndex);
        this.bitIndex += 1;
        if (this.bitIndex === 8) {
            this.chunks.push(this.currentByte);
            this.currentByte = 0;
            this.bitIndex = 0;
        }
    }
    writeBits(value, width) {
        if (!Number.isInteger(width) || width < 0 || width > 32) {
            throw new RangeError(`不支持的写位宽: ${width}`);
        }
        const unsigned = value >>> 0;
        for (let shift = width - 1; shift >= 0; shift -= 1) {
            this.writeBit((unsigned >>> shift) & 1);
        }
    }
    writeBoundedVarint(value, maxBits = constants_1.DEFAULT_DECODE_BUDGET.maxVarintBits) {
        if (!Number.isInteger(value) || value < 0) {
            throw new RangeError(`变长整数必须为非负整数: ${value}`);
        }
        const maxAllowed = maxBits >= 31 ? 0x7fffffff : (1 << maxBits) - 1;
        if (value > maxAllowed) {
            throw new constants_1.WireCodecError('BITSTREAM_VARINT_OVERFLOW', `编码变长整数 ${value} 超出位宽上限 ${maxBits} bit`);
        }
        let remaining = value >>> 0;
        do {
            let group = remaining & 0x7f;
            remaining >>>= 7;
            if (remaining > 0)
                group |= 0x80;
            this.writeBits(group, 8);
        } while (remaining > 0);
    }
    alignToByteWithZeros() {
        if (this.bitIndex !== 0) {
            this.chunks.push(this.currentByte);
            this.currentByte = 0;
            this.bitIndex = 0;
        }
    }
    writeAlignedBytes(source) {
        this.alignToByteWithZeros();
        for (let i = 0; i < source.byteLength; i += 1) {
            this.chunks.push(source[i]);
        }
    }
    finish() {
        this.alignToByteWithZeros();
        return Buffer.from(this.chunks);
    }
}
exports.BitWriter = BitWriter;
class BitReader {
    buffer;
    baseByteOffset;
    bitCursor = 0;
    totalBits;
    constructor(buffer, baseByteOffset = 0) {
        this.buffer = buffer;
        this.baseByteOffset = baseByteOffset;
        this.totalBits = buffer.byteLength * 8;
    }
    get currentByteApprox() {
        return this.baseByteOffset + (this.bitCursor >>> 3);
    }
    get remainingBits() {
        return this.totalBits - this.bitCursor;
    }
    readBit() {
        if (this.bitCursor >= this.totalBits) {
            throw new constants_1.WireCodecError('BITSTREAM_TRUNCATED', '内层比特流提前截断，无法继续读取位', this.currentByteApprox);
        }
        const bytePos = this.bitCursor >>> 3;
        const bitOffset = 7 - (this.bitCursor & 7);
        this.bitCursor += 1;
        return (this.buffer[bytePos] >>> bitOffset) & 1;
    }
    readBits(width) {
        if (!Number.isInteger(width) || width < 0 || width > 32) {
            throw new RangeError(`不支持的读位宽: ${width}`);
        }
        if (width === 0)
            return 0;
        if (this.remainingBits < width) {
            throw new constants_1.WireCodecError('BITSTREAM_TRUNCATED', `剩余 ${this.remainingBits} bit，不足以读取 ${width} bit`, this.currentByteApprox);
        }
        let acc = 0;
        for (let i = 0; i < width; i += 1) {
            acc = acc * 2 + this.readBit();
        }
        return acc >>> 0;
    }
    readBoundedVarint(maxBits = constants_1.DEFAULT_DECODE_BUDGET.maxVarintBits) {
        const startOffset = this.currentByteApprox;
        const maxGroups = Math.ceil(maxBits / 7);
        const maxAllowed = maxBits >= 31 ? 0x7fffffff : (1 << maxBits) - 1;
        let result = 0;
        let shift = 0;
        for (let groupIndex = 0; groupIndex < maxGroups; groupIndex += 1) {
            const group = this.readBits(8);
            const payload = group & 0x7f;
            const hasMore = (group & 0x80) !== 0;
            if (groupIndex > 0 && payload === 0 && !hasMore) {
                throw new constants_1.WireCodecError('BITSTREAM_VARINT_OVERLONG', '检测到非最小冗余前导零的变长整数编码', startOffset);
            }
            const added = payload * 2 ** shift;
            if (!Number.isSafeInteger(result + added) || result + added > maxAllowed) {
                throw new constants_1.WireCodecError('BITSTREAM_VARINT_OVERFLOW', `变长整数解码超出 ${maxBits} bit 安全门禁`, startOffset);
            }
            result += added;
            if (!hasMore)
                return result;
            shift += 7;
        }
        throw new constants_1.WireCodecError('BITSTREAM_VARINT_OVERFLOW', `变长整数延续位超过 ${maxGroups} 字节上限`, startOffset);
    }
    verifyAndConsumeByteAlignment() {
        const remainder = this.bitCursor & 7;
        if (remainder === 0)
            return;
        if (this.readBits(8 - remainder) !== 0) {
            throw new constants_1.WireCodecError('BITSTREAM_PADDING_NONZERO', '内层比特流对齐填充位包含非零脏比特', this.currentByteApprox);
        }
    }
    readAlignedBytes(byteCount) {
        this.verifyAndConsumeByteAlignment();
        if (this.remainingBits < byteCount * 8) {
            throw new constants_1.WireCodecError('BITSTREAM_TRUNCATED', `对齐字节块长度 ${byteCount} 超出剩余边界`, this.currentByteApprox);
        }
        const byteStart = this.bitCursor >>> 3;
        this.bitCursor += byteCount * 8;
        return this.buffer.subarray(byteStart, byteStart + byteCount);
    }
    verifyAllRemainingZeroPadding() {
        this.verifyAndConsumeByteAlignment();
        if (this.remainingBits > 0) {
            throw new constants_1.WireCodecError('BITSTREAM_LENGTH_MISMATCH', `EOS 标记后仍残留 ${this.remainingBits >>> 3} 个未消费字节`, this.currentByteApprox);
        }
    }
}
exports.BitReader = BitReader;
function findBestWindowMatch(input, position, windowLimit) {
    const maxLen = Math.min(258, input.byteLength - position);
    if (maxLen < 4 || position === 0)
        return null;
    const searchStart = Math.max(0, position - windowLimit);
    let bestDistance = 0;
    let bestLength = 3;
    for (let candidate = position - 1; candidate >= searchStart; candidate -= 1) {
        if (input[candidate] !== input[position] || input[candidate + bestLength - 1] !== input[position + bestLength - 1]) {
            continue;
        }
        let len = 0;
        while (len < maxLen && input[candidate + len] === input[position + len])
            len += 1;
        if (len > bestLength) {
            bestLength = len;
            bestDistance = position - candidate;
            if (bestLength === maxLen)
                break;
        }
    }
    return bestLength >= 4 ? { distance: bestDistance, length: bestLength } : null;
}
function countByteRepeatRun(input, position) {
    const maxRun = Math.min(4096, input.byteLength - position);
    if (maxRun < 4)
        return 0;
    const target = input[position];
    let run = 1;
    while (run < maxRun && input[position + run] === target)
        run += 1;
    return run >= 4 ? run : 0;
}
function compressLzRle(plain, budget = constants_1.DEFAULT_DECODE_BUDGET) {
    if (plain.byteLength > budget.maxFrameUncompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `待压缩载荷 ${plain.byteLength} 超出上限 ${budget.maxFrameUncompressedBytes}`);
    }
    const writer = new BitWriter();
    writer.writeBits(constants_1.LZ_STREAM_MAGIC_BYTE, 8);
    writer.writeBoundedVarint(plain.byteLength, budget.maxVarintBits);
    let cursor = 0;
    let literalStart = 0;
    const flushLiterals = (endExclusive) => {
        let offset = literalStart;
        while (offset < endExclusive) {
            const chunkLen = Math.min(256, endExclusive - offset);
            writer.writeBits(TOKEN_LITERAL_RUN, 2);
            writer.writeBoundedVarint(chunkLen, budget.maxVarintBits);
            for (let i = 0; i < chunkLen; i += 1)
                writer.writeBits(plain[offset + i], 8);
            offset += chunkLen;
        }
    };
    while (cursor < plain.byteLength) {
        const rleRun = countByteRepeatRun(plain, cursor);
        const match = findBestWindowMatch(plain, cursor, budget.maxSlidingWindowBytes);
        if (rleRun >= 4 && (!match || rleRun >= match.length)) {
            flushLiterals(cursor);
            writer.writeBits(TOKEN_RLE_BYTE, 2);
            writer.writeBoundedVarint(rleRun, budget.maxVarintBits);
            writer.writeBits(plain[cursor], 8);
            cursor += rleRun;
            literalStart = cursor;
        }
        else if (match && match.length >= 4) {
            flushLiterals(cursor);
            writer.writeBits(TOKEN_WINDOW_MATCH, 2);
            writer.writeBoundedVarint(match.distance, budget.maxVarintBits);
            writer.writeBoundedVarint(match.length, budget.maxVarintBits);
            cursor += match.length;
            literalStart = cursor;
        }
        else {
            cursor += 1;
        }
    }
    flushLiterals(plain.byteLength);
    writer.writeBits(TOKEN_END_OF_STREAM, 2);
    return writer.finish();
}
function enforceOutputBudget(nextOutputBytes, compressedByteLength, budget, byteOffset) {
    if (nextOutputBytes > budget.maxFrameUncompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_UNCOMPRESSED_SIZE_EXCEEDED', `解压累计输出 ${nextOutputBytes} 超出预算 ${budget.maxFrameUncompressedBytes}`, byteOffset);
    }
    const maxAllowedByRatio = Math.max(budget.expansionGraceBytes, Math.max(1, compressedByteLength) * budget.maxExpansionRatio);
    if (nextOutputBytes > maxAllowedByRatio) {
        throw new constants_1.WireCodecError('BUDGET_EXPANSION_RATIO_EXCEEDED', `解压输出 ${nextOutputBytes} 突破膨胀比门禁 (${budget.maxExpansionRatio}x)`, byteOffset);
    }
}
function decompressLzRle(compressed, budget = constants_1.DEFAULT_DECODE_BUDGET, baseByteOffset = 0) {
    if (compressed.byteLength === 0) {
        throw new constants_1.WireCodecError('BITSTREAM_TRUNCATED', '压缩载荷为空，缺少比特流头部', baseByteOffset);
    }
    if (compressed.byteLength > budget.maxFrameCompressedBytes) {
        throw new constants_1.WireCodecError('BUDGET_COMPRESSED_SIZE_EXCEEDED', `压缩载荷 ${compressed.byteLength} 超出上限 ${budget.maxFrameCompressedBytes}`, baseByteOffset);
    }
    const reader = new BitReader(compressed, baseByteOffset);
    const magic = reader.readBits(8);
    if (magic !== constants_1.LZ_STREAM_MAGIC_BYTE) {
        throw new constants_1.WireCodecError('BITSTREAM_BAD_MAGIC', `内层比特流魔数 0x${magic.toString(16)} 非法`, baseByteOffset);
    }
    const declaredOutputLen = reader.readBoundedVarint(budget.maxVarintBits);
    enforceOutputBudget(declaredOutputLen, compressed.byteLength, budget, reader.currentByteApprox);
    const output = Buffer.alloc(declaredOutputLen);
    let outPos = 0;
    let sawEos = false;
    while (!sawEos) {
        const tokenOffset = reader.currentByteApprox;
        const tokenKind = reader.readBits(2);
        if (tokenKind === TOKEN_LITERAL_RUN) {
            const litLen = reader.readBoundedVarint(budget.maxVarintBits);
            if (litLen <= 0 || outPos + litLen > declaredOutputLen) {
                enforceOutputBudget(outPos + Math.max(0, litLen), compressed.byteLength, budget, tokenOffset);
                throw new constants_1.WireCodecError('BITSTREAM_LENGTH_MISMATCH', '字面量块长度非法或越过声明长度', tokenOffset);
            }
            enforceOutputBudget(outPos + litLen, compressed.byteLength, budget, tokenOffset);
            for (let i = 0; i < litLen; i += 1)
                output[outPos++] = reader.readBits(8);
        }
        else if (tokenKind === TOKEN_RLE_BYTE) {
            const repeatCount = reader.readBoundedVarint(budget.maxVarintBits);
            enforceOutputBudget(outPos + Math.max(0, repeatCount), compressed.byteLength, budget, tokenOffset);
            if (repeatCount <= 0 || outPos + repeatCount > declaredOutputLen) {
                throw new constants_1.WireCodecError('BITSTREAM_LENGTH_MISMATCH', '游程重复次数非法或越过声明长度', tokenOffset);
            }
            output.fill(reader.readBits(8), outPos, outPos + repeatCount);
            outPos += repeatCount;
        }
        else if (tokenKind === TOKEN_WINDOW_MATCH) {
            const distance = reader.readBoundedVarint(budget.maxVarintBits);
            const matchLen = reader.readBoundedVarint(budget.maxVarintBits);
            if (distance === 0) {
                throw new constants_1.WireCodecError('BITSTREAM_ZERO_OFFSET', '滑动窗口回引偏移为 0，拒绝零距离死循环指令', tokenOffset);
            }
            if (distance > outPos || distance > budget.maxSlidingWindowBytes) {
                throw new constants_1.WireCodecError('BITSTREAM_BACKREF_OOB', `回引偏移 ${distance} 越出可用窗口`, tokenOffset);
            }
            enforceOutputBudget(outPos + Math.max(0, matchLen), compressed.byteLength, budget, tokenOffset);
            if (matchLen <= 0 || outPos + matchLen > declaredOutputLen) {
                throw new constants_1.WireCodecError('BITSTREAM_LENGTH_MISMATCH', '滑动窗口回引输出长度非法', tokenOffset);
            }
            for (let i = 0; i < matchLen; i += 1) {
                output[outPos] = output[outPos - distance];
                outPos += 1;
            }
        }
        else {
            sawEos = true;
        }
    }
    if (outPos !== declaredOutputLen) {
        throw new constants_1.WireCodecError('BITSTREAM_LENGTH_MISMATCH', `实际产出 ${outPos} 字节与头部声明 ${declaredOutputLen} 不一致`, reader.currentByteApprox);
    }
    reader.verifyAllRemainingZeroPadding();
    return output;
}
