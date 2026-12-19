/* 轻量级纯 JS 二维码生成器（ISO/IEC 18004 QR Code Model 2）
 * 支持 Byte 模式、版本 1~10、纠错等级 M，零外部依赖。
 * 兼容浏览器经典脚本（挂载 globalThis.QrLite）与 Node.js（module.exports）。
 */
(function (root) {
  'use strict';

  // ISO/IEC 18004 纠错等级 M（格式位 00），版本 1~10 参数表
  // dataCodewords: 数据码字总数；ecPerBlock: 每块纠错码字数；
  // b1/d1: 第一组块数与每块数据码字数；b2/d2: 第二组块数与每块数据码字数；align: 对齐图案中心坐标
  var VERSION_SPECS = [
    null,
    { version: 1,  dataCodewords: 16,  ecPerBlock: 10, b1: 1, d1: 16, b2: 0, d2: 0,  align: [] },
    { version: 2,  dataCodewords: 28,  ecPerBlock: 16, b1: 1, d1: 28, b2: 0, d2: 0,  align: [6, 18] },
    { version: 3,  dataCodewords: 44,  ecPerBlock: 26, b1: 1, d1: 44, b2: 0, d2: 0,  align: [6, 22] },
    { version: 4,  dataCodewords: 64,  ecPerBlock: 18, b1: 2, d1: 32, b2: 0, d2: 0,  align: [6, 26] },
    { version: 5,  dataCodewords: 86,  ecPerBlock: 24, b1: 2, d1: 43, b2: 0, d2: 0,  align: [6, 30] },
    { version: 6,  dataCodewords: 108, ecPerBlock: 16, b1: 4, d1: 27, b2: 0, d2: 0,  align: [6, 34] },
    { version: 7,  dataCodewords: 124, ecPerBlock: 18, b1: 4, d1: 31, b2: 0, d2: 0,  align: [6, 22, 38] },
    { version: 8,  dataCodewords: 154, ecPerBlock: 22, b1: 2, d1: 38, b2: 2, d2: 39, align: [6, 24, 42] },
    { version: 9,  dataCodewords: 182, ecPerBlock: 22, b1: 3, d1: 36, b2: 2, d2: 37, align: [6, 26, 46] },
    { version: 10, dataCodewords: 216, ecPerBlock: 26, b1: 4, d1: 43, b2: 1, d2: 44, align: [6, 28, 50] }
  ];

  // EC Level M 对应格式信息高 2 位：00
  var EC_LEVEL_M_BITS = 0;

  // ==================== UTF-8 编码工具 ====================

  function utf8Encode(str) {
    var input = String(str);
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(input);
    }
    var bytes = [];
    for (var i = 0; i < input.length; i++) {
      var code = input.charCodeAt(i);
      if (code < 0x80) {
        bytes.push(code);
      } else if (code < 0x800) {
        bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < input.length) {
        var next = input.charCodeAt(++i);
        var cp = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        bytes.push(
          0xf0 | (cp >> 18),
          0x80 | ((cp >> 12) & 0x3f),
          0x80 | ((cp >> 6) & 0x3f),
          0x80 | (cp & 0x3f)
        );
      } else {
        bytes.push(
          0xe0 | (code >> 12),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
      }
    }
    return new Uint8Array(bytes);
  }

  // ==================== GF(256) 与 Reed-Solomon 纠错编码 ====================

  // 有限域 GF(256)，本原多项式 x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
  var GF_EXP = new Uint8Array(512);
  var GF_LOG = new Uint8Array(256);
  (function initGaloisTables() {
    var val = 1;
    for (var i = 0; i < 255; i++) {
      GF_EXP[i] = val;
      GF_LOG[val] = i;
      val <<= 1;
      if (val & 0x100) {
        val ^= 0x11d;
      }
    }
    for (var j = 255; j < 512; j++) {
      GF_EXP[j] = GF_EXP[j - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  // 构造阶数为 degree 的 RS 生成多项式（省略首项系数 1，返回长度为 degree 的系数数组）
  function rsGeneratorPoly(degree) {
    var poly = new Uint8Array(degree);
    poly[degree - 1] = 1;
    var rootVal = 1;
    for (var i = 0; i < degree; i++) {
      for (var j = 0; j < degree; j++) {
        poly[j] = gfMul(poly[j], rootVal);
        if (j + 1 < degree) {
          poly[j] ^= poly[j + 1];
        }
      }
      rootVal = gfMul(rootVal, 2);
    }
    return poly;
  }

  // 计算单个数据块的 RS 纠错码字
  function rsComputeRemainder(data, ecCount) {
    var gen = rsGeneratorPoly(ecCount);
    var rem = new Uint8Array(ecCount);
    for (var i = 0; i < data.length; i++) {
      var factor = data[i] ^ rem[0];
      for (var j = 0; j < ecCount - 1; j++) {
        rem[j] = rem[j + 1] ^ gfMul(gen[j], factor);
      }
      rem[ecCount - 1] = gfMul(gen[ecCount - 1], factor);
    }
    return rem;
  }

  // ==================== 数据编码与块交织 ====================

  // 根据字节长度选择最小的适配版本（1~10）
  function selectVersion(byteLength) {
    for (var v = 1; v <= 10; v++) {
      var spec = VERSION_SPECS[v];
      var countBits = v <= 9 ? 8 : 16;
      var maxBytes = Math.floor((spec.dataCodewords * 8 - 4 - countBits) / 8);
      if (byteLength <= maxBytes) {
        return spec;
      }
    }
    throw new Error('二维码内容过长（超出版本 10 纠错等级 M 最大容量 213 字节）');
  }

  // 将 UTF-8 字节编码为 Byte 模式数据码字序列
  function encodeDataCodewords(bytes, spec) {
    var bits = [];
    function pushBits(val, len) {
      for (var i = len - 1; i >= 0; i--) {
        bits.push((val >>> i) & 1);
      }
    }

    // Byte 模式指示符：0100
    pushBits(0x04, 4);
    // 字符计数指示符：版本 1~9 为 8 位，版本 10 为 16 位
    var countBits = spec.version <= 9 ? 8 : 16;
    pushBits(bytes.length, countBits);

    for (var i = 0; i < bytes.length; i++) {
      pushBits(bytes[i], 8);
    }

    var capacityBits = spec.dataCodewords * 8;
    // 终止符（最多 4 个 0）
    var termLen = Math.min(4, capacityBits - bits.length);
    for (var t = 0; t < termLen; t++) bits.push(0);

    // 补零对齐到字节边界
    while (bits.length % 8 !== 0) bits.push(0);

    // 转为字节并交替填充 0xEC / 0x11
    var codewords = new Uint8Array(spec.dataCodewords);
    var byteIdx = 0;
    for (var b = 0; b < bits.length; b += 8) {
      var val = 0;
      for (var k = 0; k < 8; k++) {
        val = (val << 1) | bits[b + k];
      }
      codewords[byteIdx++] = val;
    }

    var padToggle = 0;
    while (byteIdx < spec.dataCodewords) {
      codewords[byteIdx++] = padToggle === 0 ? 0xec : 0x11;
      padToggle ^= 1;
    }
    return codewords;
  }

  // 分块计算 RS 纠错码字并按规范交织
  function buildInterleavedCodewords(dataCodewords, spec) {
    var dataBlocks = [];
    var ecBlocks = [];
    var offset = 0;

    for (var i = 0; i < spec.b1; i++) {
      var block1 = dataCodewords.subarray(offset, offset + spec.d1);
      offset += spec.d1;
      dataBlocks.push(block1);
      ecBlocks.push(rsComputeRemainder(block1, spec.ecPerBlock));
    }
    for (var j = 0; j < spec.b2; j++) {
      var block2 = dataCodewords.subarray(offset, offset + spec.d2);
      offset += spec.d2;
      dataBlocks.push(block2);
      ecBlocks.push(rsComputeRemainder(block2, spec.ecPerBlock));
    }

    var maxDataLen = Math.max(spec.d1, spec.d2);
    var totalBlocks = dataBlocks.length;
    var result = [];

    // 先交织数据码字
    for (var d = 0; d < maxDataLen; d++) {
      for (var bi = 0; bi < totalBlocks; bi++) {
        if (d < dataBlocks[bi].length) {
          result.push(dataBlocks[bi][d]);
        }
      }
    }
    // 再交织纠错码字
    for (var e = 0; e < spec.ecPerBlock; e++) {
      for (var ei = 0; ei < totalBlocks; ei++) {
        result.push(ecBlocks[ei][e]);
      }
    }
    return new Uint8Array(result);
  }

  // ==================== 矩阵绘制与功能图案 ====================

  function createGrid(size, fillValue) {
    var grid = new Array(size);
    for (var y = 0; y < size; y++) {
      var row = new Array(size);
      for (var x = 0; x < size; x++) {
        row[x] = fillValue;
      }
      grid[y] = row;
    }
    return grid;
  }

  // 写入功能模块并标记为不可掩码
  function setFunctionModule(modules, isFunction, x, y, isDark) {
    modules[y][x] = isDark;
    isFunction[y][x] = true;
  }

  // 绘制 7x7 定位图案及周围 1 格白色分隔符
  function drawFinderPattern(modules, isFunction, size, originX, originY) {
    for (var dy = -1; dy <= 7; dy++) {
      var y = originY + dy;
      if (y < 0 || y >= size) continue;
      for (var dx = -1; dx <= 7; dx++) {
        var x = originX + dx;
        if (x < 0 || x >= size) continue;
        var inOuter = dx >= 0 && dx <= 6 && dy >= 0 && dy <= 6;
        var isDark = false;
        if (inOuter) {
          var dist = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
          isDark = dist !== 2;
        }
        setFunctionModule(modules, isFunction, x, y, isDark);
      }
    }
  }

  // 绘制 5x5 对齐图案
  function drawAlignmentPattern(modules, isFunction, cx, cy) {
    for (var dy = -2; dy <= 2; dy++) {
      for (var dx = -2; dx <= 2; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFunctionModule(modules, isFunction, cx + dx, cy + dy, dist !== 1);
      }
    }
  }

  // 计算并写入版本信息（仅版本 >= 7，BCH(18,6) 生成多项式 0x1f25）
  function drawVersionInfo(modules, isFunction, size, version) {
    if (version < 7) return;
    var rem = version;
    for (var i = 0; i < 12; i++) {
      rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    }
    var bits = (version << 12) | rem;
    for (var bitIdx = 0; bitIdx < 18; bitIdx++) {
      var isDark = ((bits >>> bitIdx) & 1) !== 0;
      var a = size - 11 + (bitIdx % 3);
      var b = Math.floor(bitIdx / 3);
      // 右上角（3 列 x 6 行）与左下角（6 列 x 3 行）
      setFunctionModule(modules, isFunction, a, b, isDark);
      setFunctionModule(modules, isFunction, b, a, isDark);
    }
  }

  // 计算并写入格式信息（BCH(15,5) 生成多项式 0x537，异或掩码 0x5412）
  function drawFormatInfo(modules, isFunction, size, maskPattern) {
    var data = (EC_LEVEL_M_BITS << 3) | maskPattern;
    var rem = data;
    for (var i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    }
    var bits = ((data << 10) | rem) ^ 0x5412;

    // 副本 1：环绕左上定位图案
    for (var k = 0; k <= 5; k++) {
      setFunctionModule(modules, isFunction, 8, k, ((bits >>> k) & 1) !== 0);
    }
    setFunctionModule(modules, isFunction, 8, 7, ((bits >>> 6) & 1) !== 0);
    setFunctionModule(modules, isFunction, 8, 8, ((bits >>> 7) & 1) !== 0);
    setFunctionModule(modules, isFunction, 7, 8, ((bits >>> 8) & 1) !== 0);
    for (var m = 9; m < 15; m++) {
      setFunctionModule(modules, isFunction, 14 - m, 8, ((bits >>> m) & 1) !== 0);
    }

    // 副本 2：右上定位图案下方（位 0~7）与左下定位图案右侧（位 8~14）
    for (var n = 0; n < 8; n++) {
      setFunctionModule(modules, isFunction, size - 1 - n, 8, ((bits >>> n) & 1) !== 0);
    }
    for (var p = 8; p < 15; p++) {
      setFunctionModule(modules, isFunction, 8, size - 15 + p, ((bits >>> p) & 1) !== 0);
    }

    // 固定深色模块
    setFunctionModule(modules, isFunction, 8, size - 8, true);
  }

  // 绘制所有功能图案并预留格式/版本信息区域
  function drawFunctionPatterns(modules, isFunction, spec, size) {
    // 三个定位图案与分隔符
    drawFinderPattern(modules, isFunction, size, 0, 0);
    drawFinderPattern(modules, isFunction, size, size - 7, 0);
    drawFinderPattern(modules, isFunction, size, 0, size - 7);

    // 时序图案（第 6 行与第 6 列）
    for (var i = 8; i < size - 8; i++) {
      var dark = i % 2 === 0;
      setFunctionModule(modules, isFunction, i, 6, dark);
      setFunctionModule(modules, isFunction, 6, i, dark);
    }

    // 对齐图案（跳过与定位图案重叠的三个角）
    var coords = spec.align;
    for (var r = 0; r < coords.length; r++) {
      for (var c = 0; c < coords.length; c++) {
        var isTopLeft = r === 0 && c === 0;
        var isTopRight = r === 0 && c === coords.length - 1;
        var isBottomLeft = r === coords.length - 1 && c === 0;
        if (isTopLeft || isTopRight || isBottomLeft) continue;
        drawAlignmentPattern(modules, isFunction, coords[c], coords[r]);
      }
    }

    // 预留格式信息与深色模块（掩码阶段会填入正式值）
    drawFormatInfo(modules, isFunction, size, 0);
    // 写入版本信息（版本 >= 7）
    drawVersionInfo(modules, isFunction, size, spec.version);
  }

  // 按标准 Z 字形顺序放置所有交织码字位
  function placeCodewords(modules, isFunction, size, codewords) {
    var bitIdx = 0;
    var totalBits = codewords.length * 8;

    for (var right = size - 1; right >= 1; right -= 2) {
      // 跳过第 6 列垂直时序图案
      if (right === 6) right = 5;
      var upward = (((right + 1) & 2) === 0);
      for (var vert = 0; vert < size; vert++) {
        var y = upward ? size - 1 - vert : vert;
        for (var j = 0; j < 2; j++) {
          var x = right - j;
          if (!isFunction[y][x]) {
            var bit = false;
            if (bitIdx < totalBits) {
              bit = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) !== 0;
              bitIdx++;
            }
            modules[y][x] = bit;
          }
        }
      }
    }
  }

  // ==================== 掩码与罚分评估（ISO/IEC 18004） ====================

  function maskCondition(mask, x, y) {
    switch (mask) {
      case 0: return (y + x) % 2 === 0;
      case 1: return y % 2 === 0;
      case 2: return x % 3 === 0;
      case 3: return (y + x) % 3 === 0;
      case 4: return (Math.floor(y / 2) + Math.floor(x / 3)) % 2 === 0;
      case 5: return ((y * x) % 2) + ((y * x) % 3) === 0;
      case 6: return (((y * x) % 2) + ((y * x) % 3)) % 2 === 0;
      case 7: return (((y + x) % 2) + ((y * x) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function applyMask(modules, isFunction, size, mask) {
    for (var y = 0; y < size; y++) {
      for (var x = 0; x < size; x++) {
        if (!isFunction[y][x] && maskCondition(mask, x, y)) {
          modules[y][x] = !modules[y][x];
        }
      }
    }
  }

  // 检测单行/单列中的伪定位图案 10111010000 或 00001011101
  function countFinderLikePatterns(line) {
    var count = 0;
    var len = line.length;
    for (var i = 0; i <= len - 11; i++) {
      var pat1 =
        line[i] && !line[i + 1] && line[i + 2] && line[i + 3] && line[i + 4] &&
        !line[i + 5] && line[i + 6] && !line[i + 7] && !line[i + 8] && !line[i + 9] && !line[i + 10];
      var pat2 =
        !line[i] && !line[i + 1] && !line[i + 2] && !line[i + 3] && line[i + 4] &&
        !line[i + 5] && line[i + 6] && line[i + 7] && line[i + 8] && !line[i + 9] && line[i + 10];
      if (pat1 || pat2) count++;
    }
    return count;
  }

  // 计算四项标准掩码罚分总和
  function computePenaltyScore(modules, size) {
    var score = 0;
    var y, x;

    // 规则 1：同行/同列连续 5 个及以上同色模块
    for (y = 0; y < size; y++) {
      var rowRunColor = modules[y][0];
      var rowRunLen = 1;
      for (x = 1; x < size; x++) {
        if (modules[y][x] === rowRunColor) {
          rowRunLen++;
          if (rowRunLen === 5) score += 3;
          else if (rowRunLen > 5) score += 1;
        } else {
          rowRunColor = modules[y][x];
          rowRunLen = 1;
        }
      }
      score += countFinderLikePatterns(modules[y]) * 40;
    }

    var colBuf = new Array(size);
    for (x = 0; x < size; x++) {
      var colRunColor = modules[0][x];
      var colRunLen = 1;
      colBuf[0] = colRunColor;
      for (y = 1; y < size; y++) {
        var cur = modules[y][x];
        colBuf[y] = cur;
        if (cur === colRunColor) {
          colRunLen++;
          if (colRunLen === 5) score += 3;
          else if (colRunLen > 5) score += 1;
        } else {
          colRunColor = cur;
          colRunLen = 1;
        }
      }
      score += countFinderLikePatterns(colBuf) * 40;
    }

    // 规则 2：2x2 同色方块
    for (y = 0; y < size - 1; y++) {
      for (x = 0; x < size - 1; x++) {
        var color = modules[y][x];
        if (color === modules[y][x + 1] && color === modules[y + 1][x] && color === modules[y + 1][x + 1]) {
          score += 3;
        }
      }
    }

    // 规则 4：深浅模块比例偏离 50% 的程度
    var darkCount = 0;
    for (y = 0; y < size; y++) {
      for (x = 0; x < size; x++) {
        if (modules[y][x]) darkCount++;
      }
    }
    var total = size * size;
    var k = Math.ceil(Math.abs(darkCount * 20 - total * 10) / total) - 1;
    if (k > 0) score += k * 10;

    return score;
  }

  // ==================== 对外 API ====================

  // 生成标准 QR 二维布尔矩阵 matrix[y][x]（true 表示深色模块）
  function generateMatrix(text) {
    var bytes = utf8Encode(text === undefined || text === null ? '' : String(text));
    var spec = selectVersion(bytes.length);
    var size = 17 + 4 * spec.version;

    var dataCodewords = encodeDataCodewords(bytes, spec);
    var allCodewords = buildInterleavedCodewords(dataCodewords, spec);

    var modules = createGrid(size, false);
    var isFunction = createGrid(size, false);

    drawFunctionPatterns(modules, isFunction, spec, size);
    placeCodewords(modules, isFunction, size, allCodewords);

    // 评估全部 8 种掩码并选择罚分最低的方案
    var bestMask = 0;
    var bestPenalty = Infinity;
    for (var mask = 0; mask < 8; mask++) {
      applyMask(modules, isFunction, size, mask);
      drawFormatInfo(modules, isFunction, size, mask);
      var penalty = computePenaltyScore(modules, size);
      if (penalty < bestPenalty) {
        bestPenalty = penalty;
        bestMask = mask;
      }
      // 撤销本次掩码（异或自反）
      applyMask(modules, isFunction, size, mask);
    }

    // 应用最终选定的最佳掩码与格式信息
    applyMask(modules, isFunction, size, bestMask);
    drawFormatInfo(modules, isFunction, size, bestMask);

    return modules;
  }

  // 转义 SVG 属性字符串
  function escapeAttr(val) {
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/"/g, '&quot;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  // 生成紧凑锐利的 SVG 字符串（单路径合并水平连续深色模块）
  function toSvg(text, options) {
    var opts = options || {};
    var size = typeof opts.size === 'number' && opts.size > 0 ? opts.size : 200;
    var margin = typeof opts.margin === 'number' && opts.margin >= 0 ? Math.floor(opts.margin) : 4;
    var dark = typeof opts.dark === 'string' && opts.dark.length > 0 ? opts.dark : '#140e0c';
    var light = typeof opts.light === 'string' && opts.light.length > 0 ? opts.light : '#ffffff';

    var matrix = generateMatrix(text);
    var dim = matrix.length;
    var viewSize = dim + margin * 2;
    var parts = [];

    for (var y = 0; y < dim; y++) {
      var row = matrix[y];
      var x = 0;
      while (x < dim) {
        if (!row[x]) {
          x++;
          continue;
        }
        var runStart = x;
        while (x < dim && row[x]) {
          x++;
        }
        var runLen = x - runStart;
        parts.push('M' + (runStart + margin) + ' ' + (y + margin) + 'h' + runLen + 'v1h-' + runLen + 'z');
      }
    }

    return (
      '<svg xmlns="http://www.w3.org/2000/svg" width="' + size + '" height="' + size + '" ' +
      'viewBox="0 0 ' + viewSize + ' ' + viewSize + '" shape-rendering="crispEdges">' +
      '<rect width="' + viewSize + '" height="' + viewSize + '" fill="' + escapeAttr(light) + '"/>' +
      '<path d="' + parts.join('') + '" fill="' + escapeAttr(dark) + '"/>' +
      '</svg>'
    );
  }

  var api = {
    generateMatrix: generateMatrix,
    toSvg: toSvg
  };

  if (typeof globalThis !== 'undefined') {
    globalThis.QrLite = api;
  } else if (root) {
    root.QrLite = api;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(typeof window !== 'undefined' ? window : this);
