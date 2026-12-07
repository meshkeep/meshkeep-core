// RFC 6330 conformance harness: drives OpenRQ, the independent implementation.
// Fetched at a pinned commit at test time; see ../run-openrq.sh and ../README.md.
//
// Usage:
//   java Harness generate <commit> <cases.txt> <outdir>
//       Encodes every case with OpenRQ and writes <outdir>/<group>.json.
//   java Harness check <cases.txt> <meshkeep-symbols.txt>
//       Compares Meshkeep's symbols with OpenRQ's, byte for byte, and decodes
//       every decode set from Meshkeep's symbols with OpenRQ.
//
// OpenRQ supports any Z but fixes N = 1 and Al = 1. For N or Al other than 1
// the harness applies RFC 6330 section 4.4.1.2 itself: it partitions the
// object into source blocks and sub-blocks, encodes or decodes each sub-block
// with OpenRQ as an object with Z = 1, N = 1, and joins the sub-symbols. This
// is exact because RaptorQ acts on each byte position of a symbol
// independently. For Z above 1 with N = 1 and Al = 1 it does both and fails
// if they differ, which checks its block partitioning against OpenRQ's own.

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import net.fec.openrq.ArrayDataDecoder;
import net.fec.openrq.ArrayDataEncoder;
import net.fec.openrq.EncodingPacket;
import net.fec.openrq.OpenRQ;
import net.fec.openrq.Parsed;
import net.fec.openrq.parameters.FECParameters;

public final class Harness {

    /** Encode symbols with total size up to this are written in full. */
    static final int FULL_SYMBOLS_LIMIT = 2048;

    static final class Case {
        String group, name;
        long f;
        int t, z, n, al;
        long seed;
        List<int[]> encode = new ArrayList<>(); // {sbn, start, end}
        List<String> decodeNames = new ArrayList<>();
        List<List<int[]>> decodeSets = new ArrayList<>(); // {sbn, esi}
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 4 && args[0].equals("generate")) {
            generate(args[1], readCases(args[2]), args[3]);
        } else if (args.length == 3 && args[0].equals("check")) {
            System.exit(check(readCases(args[1]), args[2]) ? 0 : 1);
        } else {
            System.err.println("usage: Harness generate <commit> <cases> <outdir> | check <cases> <symbols>");
            System.exit(2);
        }
    }

    // ---- cases ----

    static List<Case> readCases(String path) throws IOException {
        List<Case> cases = new ArrayList<>();
        Case c = null;
        try (BufferedReader r = new BufferedReader(new FileReader(path, StandardCharsets.US_ASCII))) {
            String line;
            while ((line = r.readLine()) != null) {
                String[] w = line.trim().split(" ");
                switch (w[0]) {
                    case "case":
                        c = new Case();
                        c.group = w[1];
                        c.name = w[2];
                        c.f = Long.parseLong(w[3]);
                        c.t = Integer.parseInt(w[4]);
                        c.z = Integer.parseInt(w[5]);
                        c.n = Integer.parseInt(w[6]);
                        c.al = Integer.parseInt(w[7]);
                        c.seed = Long.parseLong(w[8]);
                        break;
                    case "enc":
                        c.encode.add(new int[] {Integer.parseInt(w[1]), Integer.parseInt(w[2]), Integer.parseInt(w[3])});
                        break;
                    case "dec":
                        List<int[]> set = new ArrayList<>();
                        for (int i = 2; i < w.length; i++) {
                            String[] p = w[i].split(":");
                            set.add(new int[] {Integer.parseInt(p[0]), Integer.parseInt(p[1])});
                        }
                        c.decodeNames.add(w[1]);
                        c.decodeSets.add(set);
                        break;
                    case "end":
                        cases.add(c);
                        c = null;
                        break;
                    case "":
                        break;
                    default:
                        throw new IOException("bad case line: " + line);
                }
            }
        }
        return cases;
    }

    /** Object bytes: xorshift32 from the case seed, low byte of each state. */
    static byte[] data(Case c) {
        byte[] d = new byte[(int) c.f];
        int s = (int) c.seed;
        for (int i = 0; i < d.length; i++) {
            s ^= s << 13;
            s ^= s >>> 17;
            s ^= s << 5;
            d[i] = (byte) s;
        }
        return d;
    }

    // ---- RFC 6330 section 4.4.1.2 ----

    /** Partition[I, J] = (IL, IS, JL, JS). */
    static long[] partition(long i, long j) {
        long il = (i + j - 1) / j;
        long is = i / j;
        long jl = i - is * j;
        return new long[] {il, is, jl, j - jl};
    }

    /** Symbols in each source block. */
    static int[] blockSizes(Case c) {
        long kt = (c.f + c.t - 1) / c.t;
        long[] p = partition(kt, c.z);
        int[] k = new int[c.z];
        for (int b = 0; b < c.z; b++) {
            k[b] = (int) (b < p[2] ? p[0] : p[1]);
        }
        return k;
    }

    /** Sub-symbol size of each sub-block, in bytes. */
    static int[] subSymbolSizes(Case c) {
        long[] p = partition(c.t / c.al, c.n);
        int[] s = new int[c.n];
        for (int j = 0; j < c.n; j++) {
            s[j] = (int) ((j < p[2] ? p[0] : p[1]) * c.al);
        }
        return s;
    }

    // ---- encoders ----

    interface SymbolSource {
        byte[] symbol(int sbn, int esi);
    }

    static SymbolSource nativeEncoder(Case c, byte[] data) {
        final ArrayDataEncoder enc = OpenRQ.newEncoder(data, FECParameters.newParameters(c.f, c.t, c.z, c.n));
        // OpenRQ returns the object's last source symbol without its zero
        // padding; RFC 6330 symbols are T bytes, so pad it.
        return (sbn, esi) -> java.util.Arrays.copyOf(bytes(enc.sourceBlock(sbn).encodingPacket(esi).symbols()), c.t);
    }

    /** Bytes of the object in this symbol, or T for any symbol but the object's last source symbol. */
    static int transportLength(Case c, int sbn, int esi) {
        int[] k = blockSizes(c);
        if (sbn == c.z - 1 && esi == k[sbn] - 1) {
            long kt = (c.f + c.t - 1) / c.t;
            return (int) (c.f - (kt - 1) * c.t);
        }
        return c.t;
    }

    /** Block and sub-block partitioning done here; each sub-block encoded by OpenRQ. */
    static SymbolSource partitionedEncoder(Case c, byte[] data) {
        int[] k = blockSizes(c);
        int[] sub = subSymbolSizes(c);
        byte[] padded = new byte[(int) ((long) sum(k) * c.t)];
        System.arraycopy(data, 0, padded, 0, data.length);
        final ArrayDataEncoder[][] enc = new ArrayDataEncoder[c.z][c.n];
        int off = 0;
        for (int b = 0; b < c.z; b++) {
            for (int j = 0; j < c.n; j++) {
                int len = k[b] * sub[j];
                byte[] part = new byte[len];
                System.arraycopy(padded, off, part, 0, len);
                off += len;
                enc[b][j] = OpenRQ.newEncoder(part, FECParameters.newParameters(len, sub[j], 1, 1));
            }
        }
        return (sbn, esi) -> {
            ByteBuffer out = ByteBuffer.allocate(c.t);
            for (int j = 0; j < c.n; j++) {
                out.put(enc[sbn][j].sourceBlock(0).encodingPacket(esi).symbols());
            }
            return out.array();
        };
    }

    static SymbolSource encoder(Case c, byte[] data) {
        if (c.n != 1 || c.al != 1) {
            return partitionedEncoder(c, data);
        }
        SymbolSource nat = nativeEncoder(c, data);
        if (c.z == 1) {
            return nat;
        }
        SymbolSource part = partitionedEncoder(c, data);
        return (sbn, esi) -> {
            byte[] a = nat.symbol(sbn, esi);
            if (!java.util.Arrays.equals(a, part.symbol(sbn, esi))) {
                throw new IllegalStateException(c.name + ": harness partitioning disagrees with OpenRQ at " + sbn + ":" + esi);
            }
            return a;
        };
    }

    // ---- decoders ----

    /** Returns the object, or null if the set does not decode. */
    static byte[] decode(Case c, List<int[]> set, Map<Long, byte[]> symbols) {
        if (c.n == 1 && c.al == 1) {
            byte[] nat = decodeNative(c, set, symbols);
            if (c.z > 1) {
                byte[] part = decodePartitioned(c, set, symbols);
                if (!java.util.Arrays.equals(nat, part)) {
                    throw new IllegalStateException(c.name + ": harness partitioning disagrees with OpenRQ decoding");
                }
            }
            return nat;
        }
        return decodePartitioned(c, set, symbols);
    }

    static byte[] decodeNative(Case c, List<int[]> set, Map<Long, byte[]> symbols) {
        ArrayDataDecoder dec = OpenRQ.newDecoderWithZeroOverhead(FECParameters.newParameters(c.f, c.t, c.z, c.n));
        for (int[] s : set) {
            byte[] sym = symbols.get(key(s[0], s[1]));
            Parsed<EncodingPacket> p = dec.parsePacket(s[0], s[1], sym, 0, transportLength(c, s[0], s[1]), true);
            if (!p.isValid()) {
                throw new IllegalStateException(c.name + ": " + p.failureReason());
            }
            dec.sourceBlock(s[0]).putEncodingPacket(p.value());
        }
        return dec.isDataDecoded() ? dec.dataArray() : null;
    }

    static byte[] decodePartitioned(Case c, List<int[]> set, Map<Long, byte[]> symbols) {
        int[] k = blockSizes(c);
        int[] sub = subSymbolSizes(c);
        ArrayDataDecoder[][] dec = new ArrayDataDecoder[c.z][c.n];
        for (int b = 0; b < c.z; b++) {
            for (int j = 0; j < c.n; j++) {
                dec[b][j] = OpenRQ.newDecoderWithZeroOverhead(
                    FECParameters.newParameters((long) k[b] * sub[j], sub[j], 1, 1));
            }
        }
        for (int[] s : set) {
            byte[] sym = symbols.get(key(s[0], s[1]));
            int off = 0;
            for (int j = 0; j < c.n; j++) {
                ArrayDataDecoder d = dec[s[0]][j];
                Parsed<EncodingPacket> p = d.parsePacket(0, s[1], sym, off, sub[j], true);
                if (!p.isValid()) {
                    throw new IllegalStateException(c.name + ": " + p.failureReason());
                }
                d.sourceBlock(0).putEncodingPacket(p.value());
                off += sub[j];
            }
        }
        ByteBuffer out = ByteBuffer.allocate((int) ((long) sum(k) * c.t));
        for (int b = 0; b < c.z; b++) {
            for (int j = 0; j < c.n; j++) {
                if (!dec[b][j].isDataDecoded()) {
                    return null;
                }
                out.put(dec[b][j].dataArray());
            }
        }
        byte[] obj = new byte[(int) c.f];
        System.arraycopy(out.array(), 0, obj, 0, obj.length);
        return obj;
    }

    // ---- generate ----

    static void generate(String commit, List<Case> cases, String outdir) throws Exception {
        Map<String, List<Case>> groups = new LinkedHashMap<>();
        for (Case c : cases) {
            groups.computeIfAbsent(c.group, g -> new ArrayList<>()).add(c);
        }
        Files.createDirectories(Paths.get(outdir));
        for (Map.Entry<String, List<Case>> g : groups.entrySet()) {
            StringBuilder sb = new StringBuilder();
            sb.append("{\n");
            sb.append("  \"generator\": \"OpenRQ\",\n");
            sb.append("  \"openrq_commit\": \"").append(commit).append("\",\n");
            sb.append("  \"group\": \"").append(g.getKey()).append("\",\n");
            sb.append("  \"cases\": [\n");
            List<Case> list = g.getValue();
            for (int i = 0; i < list.size(); i++) {
                writeCase(sb, list.get(i));
                sb.append(i + 1 < list.size() ? ",\n" : "\n");
            }
            sb.append("  ]\n}\n");
            Files.write(Paths.get(outdir, g.getKey() + ".json"), sb.toString().getBytes(StandardCharsets.US_ASCII));
            System.out.println("wrote " + g.getKey() + ".json: " + list.size() + " cases");
        }
    }

    static void writeCase(StringBuilder sb, Case c) throws Exception {
        byte[] data = data(c);
        SymbolSource enc = encoder(c, data);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        TreeMap<Long, byte[]> listed = new TreeMap<>();
        long encodeBytes = 0;
        for (int[] r : c.encode) {
            encodeBytes += (long) (r[2] - r[1]) * c.t;
        }
        for (int[] r : c.encode) {
            for (int esi = r[1]; esi < r[2]; esi++) {
                byte[] s = enc.symbol(r[0], esi);
                md.update(s);
                if (encodeBytes <= FULL_SYMBOLS_LIMIT) {
                    listed.put(key(r[0], esi), s);
                }
            }
        }
        String encodeHash = hex(md.digest());
        Map<Long, byte[]> all = new HashMap<>();
        for (List<int[]> set : c.decodeSets) {
            for (int[] s : set) {
                listed.computeIfAbsent(key(s[0], s[1]), x -> enc.symbol(s[0], s[1]));
            }
        }
        all.putAll(listed);

        sb.append("    {\n");
        sb.append("      \"name\": \"").append(c.name).append("\",\n");
        sb.append("      \"F\": ").append(c.f).append(", \"T\": ").append(c.t).append(", \"Z\": ").append(c.z)
            .append(", \"N\": ").append(c.n).append(", \"Al\": ").append(c.al).append(", \"seed\": ").append(c.seed)
            .append(",\n");
        sb.append("      \"data_sha256\": \"").append(hex(MessageDigest.getInstance("SHA-256").digest(data))).append("\",\n");
        sb.append("      \"encode\": [");
        for (int i = 0; i < c.encode.size(); i++) {
            int[] r = c.encode.get(i);
            sb.append(i > 0 ? ", " : "").append("[").append(r[0]).append(", ").append(r[1]).append(", ").append(r[2]).append("]");
        }
        sb.append("],\n");
        sb.append("      \"encode_sha256\": \"").append(encodeHash).append("\",\n");
        sb.append("      \"symbols\": [");
        boolean first = true;
        for (Map.Entry<Long, byte[]> e : listed.entrySet()) {
            sb.append(first ? "\n" : ",\n");
            first = false;
            sb.append("        [").append(e.getKey() >>> 32).append(", ").append(e.getKey() & 0xffffffffL)
                .append(", \"").append(hex(e.getValue())).append("\"]");
        }
        sb.append(first ? "],\n" : "\n      ],\n");
        sb.append("      \"decode\": [");
        for (int i = 0; i < c.decodeSets.size(); i++) {
            List<int[]> set = c.decodeSets.get(i);
            byte[] got = decode(c, set, all);
            if (got != null && !java.util.Arrays.equals(got, data)) {
                throw new IllegalStateException(c.name + "/" + c.decodeNames.get(i) + ": OpenRQ decoded wrong data");
            }
            sb.append(i > 0 ? ",\n" : "\n");
            sb.append("        {\"name\": \"").append(c.decodeNames.get(i)).append("\", \"decodable\": ")
                .append(got != null).append(", \"symbols\": [");
            for (int j = 0; j < set.size(); j++) {
                sb.append(j > 0 ? ", " : "").append("[").append(set.get(j)[0]).append(", ").append(set.get(j)[1]).append("]");
            }
            sb.append("]}");
        }
        sb.append(c.decodeSets.isEmpty() ? "]\n" : "\n      ]\n");
        sb.append("    }");
    }

    // ---- check ----

    static boolean check(List<Case> cases, String symbolsPath) throws Exception {
        Map<String, Map<Long, byte[]>> mk = new HashMap<>();
        try (BufferedReader r = new BufferedReader(new FileReader(symbolsPath, StandardCharsets.US_ASCII))) {
            String line;
            while ((line = r.readLine()) != null) {
                String[] w = line.split(" ");
                if (w.length != 5 || !w[0].equals("sym")) {
                    throw new IOException("bad symbol line");
                }
                mk.computeIfAbsent(w[1], x -> new HashMap<>())
                    .put(key(Integer.parseInt(w[2]), Integer.parseInt(w[3])), unhex(w[4]));
            }
        }
        boolean ok = true;
        long symbolCount = 0, decodeCount = 0;
        for (Case c : cases) {
            Map<Long, byte[]> ms = mk.get(c.name);
            if (ms == null) {
                System.out.println("FAIL " + c.name + ": no Meshkeep symbols");
                ok = false;
                continue;
            }
            byte[] data = data(c);
            SymbolSource enc = encoder(c, data);
            boolean caseOk = true;
            for (Map.Entry<Long, byte[]> e : ms.entrySet()) {
                int sbn = (int) (e.getKey() >>> 32), esi = (int) (e.getKey() & 0xffffffffL);
                symbolCount++;
                if (!java.util.Arrays.equals(e.getValue(), enc.symbol(sbn, esi))) {
                    System.out.println("FAIL " + c.name + ": symbol " + sbn + ":" + esi + " differs from OpenRQ");
                    caseOk = false;
                    break;
                }
            }
            for (int i = 0; i < c.decodeSets.size() && caseOk; i++) {
                byte[] got = decode(c, c.decodeSets.get(i), ms);
                decodeCount++;
                if (got != null && !java.util.Arrays.equals(got, data)) {
                    System.out.println("FAIL " + c.name + "/" + c.decodeNames.get(i) + ": OpenRQ decoded wrong data from Meshkeep symbols");
                    caseOk = false;
                } else if (got == null) {
                    // Not a failure here: below K+2 symbols a set may not
                    // decode. Agreement with Meshkeep on whether each set
                    // decodes is enforced by the golden test, not by this.
                    System.out.println("note " + c.name + "/" + c.decodeNames.get(i) + ": set does not decode in OpenRQ");
                }
            }
            ok &= caseOk;
        }
        System.out.println((ok ? "ok" : "FAILED") + ": " + cases.size() + " cases, " + symbolCount
            + " Meshkeep symbols compared, " + decodeCount + " decode sets decoded by OpenRQ");
        return ok;
    }

    // ---- helpers ----

    static long key(int sbn, int esi) {
        return ((long) sbn << 32) | (esi & 0xffffffffL);
    }

    static int sum(int[] a) {
        int s = 0;
        for (int x : a) {
            s += x;
        }
        return s;
    }

    static byte[] bytes(ByteBuffer b) {
        byte[] a = new byte[b.remaining()];
        b.get(a);
        return a;
    }

    static final char[] HEX = "0123456789abcdef".toCharArray();

    static String hex(byte[] b) {
        char[] c = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            c[2 * i] = HEX[(b[i] >> 4) & 15];
            c[2 * i + 1] = HEX[b[i] & 15];
        }
        return new String(c);
    }

    static byte[] unhex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        }
        return b;
    }

}
