package local.kirara.launcher;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/* loaded from: classes.dex */
public final class MetadataPatcher {
    private static final String ORIGINAL_API = "https://krr-prd.star-api.com";
    private static final String ORIGINAL_ASSET = "https://asset-krr-prd.star-api.com/{0}";
    private static final String REPLACEMENT_ASSET = "https://asset-raw.kirafan.cn/{0}/././.";

    private MetadataPatcher() {
    }

    public static byte[] patch(byte[] bArr, String str) {
        byte[] bArr2 = (byte[]) bArr.clone();
        replace(bArr2, 304123, ORIGINAL_API, str);
        replace(bArr2, 119654, ORIGINAL_ASSET, REPLACEMENT_ASSET);
        replace(bArr2, 6037966, ORIGINAL_ASSET, REPLACEMENT_ASSET);
        return bArr2;
    }

    private static void replace(byte[] bArr, int i, String str, String str2) {
        byte[] bytes = str.getBytes(StandardCharsets.UTF_8);
        byte[] bytes2 = str2.getBytes(StandardCharsets.UTF_8);
        if (bytes.length != bytes2.length) {
            throw new IllegalArgumentException("Replacement length mismatch at " + Integer.toHexString(i) + ": expected " + bytes.length + " bytes but got " + bytes2.length);
        }
        byte[] bArrCopyOfRange = Arrays.copyOfRange(bArr, i, bytes.length + i);
        if (!Arrays.equals(bArrCopyOfRange, bytes2) && !Arrays.equals(bArrCopyOfRange, bytes)) {
            throw new IllegalArgumentException("Unexpected metadata at " + Integer.toHexString(i) + "; use the original 3.6.0 metadata");
        }
        System.arraycopy(bytes2, 0, bArr, i, bytes2.length);
    }
}
