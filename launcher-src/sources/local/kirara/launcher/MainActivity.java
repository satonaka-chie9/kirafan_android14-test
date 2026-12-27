package local.kirara.launcher;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.provider.DocumentsContract;
import android.util.Log;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/* loaded from: classes.dex */
public final class MainActivity extends Activity {
    private static final int API_PREFIX_OFFSET = 304123;
    private static final String GAME_ACTIVITY = "com.google.firebase.MessagingUnityPlayerActivity";
    private static final String GAME_DIRECTORY = "primary:Android/data/com.aniplex.kirarafantasia/files/il2cpp";
    private static final String GAME_PACKAGE = "com.aniplex.kirarafantasia";
    private static final String METADATA_DIRECTORY = "Metadata";
    private static final String METADATA_FILENAME = "global-metadata.dat";
    private static final int PATCH_ATTEMPTS = 1200;
    private static final int REQUEST_FOLDER = 100;
    private static final String TAG = "KiraraLauncher";
    private TextView statusView;

    @Override // android.app.Activity
    protected void onCreate(Bundle bundle) {
        super.onCreate(bundle);
        this.statusView = new TextView(this);
        this.statusView.setTextSize(16.0f);
        this.statusView.setPadding(48, 48, 48, 48);
        this.statusView.setTextIsSelectable(true);
        ScrollView scrollView = new ScrollView(this);
        scrollView.addView(this.statusView);
        setContentView(scrollView);
        setStatus("Android 11～13用ローカルLauncher\n\nfiles/il2cpp フォルダを選択してください。\nMetadata と global-metadata.dat は自動で作成します。\n\nフォルダ選択画面を開きます。");
        if (bundle == null) {
            openFolder();
        }
    }

    private void openFolder() {
        try {
            Intent intent = new Intent("android.intent.action.OPEN_DOCUMENT_TREE");
            intent.putExtra("android.provider.extra.INITIAL_URI", DocumentsContract.buildDocumentUri("com.android.externalstorage.documents", GAME_DIRECTORY));
            intent.addFlags(195);
            startActivityForResult(intent, REQUEST_FOLDER);
        } catch (ActivityNotFoundException e) {
            showError("フォルダ選択画面を開けません", e);
        }
    }

    @Override // android.app.Activity
    protected void onActivityResult(int i, int i2, Intent intent) {
        super.onActivityResult(i, i2, intent);
        if (i2 != -1 || intent == null || intent.getData() == null) {
            setStatus("選択がキャンセルされました。もう一度Launcherを開いてください。");
            return;
        }
        Uri data = intent.getData();
        persistPermissions(data);
        if (i == REQUEST_FOLDER) {
            setStatus("メタデータを準備しています。このままお待ちください…");
            startPatchThread(data);
        }
    }

    private void persistPermissions(Uri uri) {
        try {
            getContentResolver().takePersistableUriPermission(uri, 3);
        } catch (SecurityException e) {
            Log.w(TAG, "Persistable permission was not available", e);
        }
    }

    private void startPatchThread(final Uri uri) {
        new Thread(new Runnable() { // from class: local.kirara.launcher.MainActivity.1
            @Override // java.lang.Runnable
            public void run() throws Throwable {
                try {
                    byte[] all = MainActivity.readAll(MainActivity.this.getAssets().open(MainActivity.METADATA_FILENAME));
                    String strTrim = new String(MainActivity.readAll(MainActivity.this.getAssets().open("api-prefix.txt")), StandardCharsets.UTF_8).trim();
                    byte[] bArrPatch = MetadataPatcher.patch(all, strTrim);
                    String strTestApi = MainActivity.this.testApi(strTrim);
                    MainActivity.this.setStatus("API自己診断: " + strTestApi + "\n\nメタデータを準備しています…");
                    boolean z = false;
                    Throwable e = null;
                    int i = 0;
                    for (int i2 = 0; i2 < MainActivity.PATCH_ATTEMPTS; i2++) {
                        try {
                            Uri uriFindOrCreateMetadata = MainActivity.this.findOrCreateMetadata(uri);
                            if (!MainActivity.this.isPatched(uriFindOrCreateMetadata, strTrim)) {
                                MainActivity.this.writeMetadata(uriFindOrCreateMetadata, bArrPatch);
                            }
                            i++;
                            if (!z) {
                                MainActivity.this.launchGame();
                                z = true;
                            }
                        } catch (FileNotFoundException | IllegalArgumentException e2) {
                            e = e2;
                            Log.w(MainActivity.TAG, "Metadata path disappeared; recreating it", e);
                        }
                        Thread.sleep(50L);
                    }
                    if (i == 0 && e != null) {
                        throw e;
                    }
                    MainActivity.this.setStatus("起動処理が完了しました。ゲーム側の表示を確認してください。\n\nAPI自己診断: " + strTestApi + "\nメタデータ最終確認: " + (MainActivity.this.isPatched(MainActivity.this.findOrCreateMetadata(uri), strTrim) ? "OK" : "元に戻っています") + "\n\n次回もこのKirara Local Launcherから起動してください。");
                } catch (Exception e3) {
                    MainActivity.this.showError("メタデータの書き換えに失敗しました", e3);
                }
            }
        }, "metadata-writer").start();
    }

    /* JADX INFO: Access modifiers changed from: private */
    public Uri findOrCreateMetadata(Uri uri) throws FileNotFoundException {
        return findOrCreateChild(uri, DocumentsContract.getDocumentId(findOrCreateChild(uri, DocumentsContract.getTreeDocumentId(uri), METADATA_DIRECTORY, "vnd.android.document/directory")), METADATA_FILENAME, "application/octet-stream");
    }

    private Uri findOrCreateChild(Uri uri, String str, String str2, String str3) throws FileNotFoundException {
        ContentResolver contentResolver = getContentResolver();
        Cursor cursorQuery = contentResolver.query(DocumentsContract.buildChildDocumentsUriUsingTree(uri, str), new String[]{"document_id", "_display_name"}, null, null, null);
        if (cursorQuery != null) {
            while (cursorQuery.moveToNext()) {
                try {
                    if (str2.equals(cursorQuery.getString(1))) {
                        Uri uriBuildDocumentUriUsingTree = DocumentsContract.buildDocumentUriUsingTree(uri, cursorQuery.getString(0));
                        if (cursorQuery != null) {
                            cursorQuery.close();
                        }
                        return uriBuildDocumentUriUsingTree;
                    }
                } finally {
                }
            }
        }
        if (cursorQuery != null) {
            cursorQuery.close();
        }
        Uri uriCreateDocument = DocumentsContract.createDocument(contentResolver, DocumentsContract.buildDocumentUriUsingTree(uri, str), str3, str2);
        if (uriCreateDocument == null) {
            throw new FileNotFoundException("Could not create " + str2);
        }
        return uriCreateDocument;
    }

    /* JADX INFO: Access modifiers changed from: private */
    public boolean isPatched(Uri uri, String str) throws IOException {
        ContentResolver contentResolver = getContentResolver();
        byte[] bytes = str.getBytes(StandardCharsets.UTF_8);
        InputStream inputStreamOpenInputStream = contentResolver.openInputStream(uri);
        try {
            if (inputStreamOpenInputStream == null) {
                throw new FileNotFoundException("Could not open selected metadata");
            }
            long j = 304123;
            while (j > 0) {
                long jSkip = inputStreamOpenInputStream.skip(j);
                if (jSkip > 0) {
                    j -= jSkip;
                } else {
                    if (inputStreamOpenInputStream.read() == -1) {
                        throw new FileNotFoundException("Metadata is shorter than expected");
                    }
                    j--;
                }
            }
            int length = bytes.length;
            byte[] bArr = new byte[length];
            int i = 0;
            while (i < length) {
                int i2 = inputStreamOpenInputStream.read(bArr, i, length - i);
                if (i2 == -1) {
                    throw new FileNotFoundException("Metadata is shorter than expected");
                }
                i += i2;
            }
            boolean zEquals = Arrays.equals(bArr, bytes);
            if (inputStreamOpenInputStream != null) {
                inputStreamOpenInputStream.close();
            }
            return zEquals;
        } catch (Throwable th) {
            if (inputStreamOpenInputStream != null) {
                try {
                    inputStreamOpenInputStream.close();
                } catch (Throwable th2) {
                    th.addSuppressed(th2);
                }
            }
            throw th;
        }
    }

    /* JADX INFO: Access modifiers changed from: private */
    /* JADX WARN: Multi-variable type inference failed */
    /* JADX WARN: Removed duplicated region for block: B:22:0x009b  */
    /* JADX WARN: Type inference failed for: r1v0 */
    /* JADX WARN: Type inference failed for: r1v2, types: [java.net.HttpURLConnection] */
    /* JADX WARN: Type inference failed for: r1v3 */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
        To view partially-correct add '--show-bad-code' argument
    */
    public java.lang.String testApi(java.lang.String r6) throws java.lang.Throwable {
        /*
            r5 = this;
            java.lang.String r0 = "KiraraLauncher"
            r1 = 0
            java.net.URL r2 = new java.net.URL     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            java.lang.StringBuilder r3 = new java.lang.StringBuilder     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            r3.<init>()     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            java.lang.StringBuilder r6 = r3.append(r6)     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            java.lang.String r3 = "/api/app/version/get?platform=2&version=3.6.0"
            java.lang.StringBuilder r6 = r6.append(r3)     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            java.lang.String r6 = r6.toString()     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            r2.<init>(r6)     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            java.net.URLConnection r6 = r2.openConnection()     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            java.net.HttpURLConnection r6 = (java.net.HttpURLConnection) r6     // Catch: java.lang.Throwable -> L63 java.lang.Exception -> L65
            r1 = 10000(0x2710, float:1.4013E-41)
            r6.setConnectTimeout(r1)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            r6.setReadTimeout(r1)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.String r1 = "GET"
            r6.setRequestMethod(r1)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            int r1 = r6.getResponseCode()     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.StringBuilder r2 = new java.lang.StringBuilder     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            r2.<init>()     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.String r3 = "API self-test returned HTTP "
            java.lang.StringBuilder r2 = r2.append(r3)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.StringBuilder r2 = r2.append(r1)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.String r2 = r2.toString()     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            android.util.Log.i(r0, r2)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.StringBuilder r2 = new java.lang.StringBuilder     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            r2.<init>()     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.String r3 = "HTTP "
            java.lang.StringBuilder r2 = r2.append(r3)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.StringBuilder r1 = r2.append(r1)     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            java.lang.String r0 = r1.toString()     // Catch: java.lang.Exception -> L61 java.lang.Throwable -> L97
            if (r6 == 0) goto L60
            r6.disconnect()
        L60:
            return r0
        L61:
            r1 = move-exception
            goto L69
        L63:
            r0 = move-exception
            goto L99
        L65:
            r6 = move-exception
            r4 = r1
            r1 = r6
            r6 = r4
        L69:
            java.lang.String r2 = "API self-test failed"
            android.util.Log.e(r0, r2, r1)     // Catch: java.lang.Throwable -> L97
            java.lang.StringBuilder r0 = new java.lang.StringBuilder     // Catch: java.lang.Throwable -> L97
            r0.<init>()     // Catch: java.lang.Throwable -> L97
            java.lang.Class r2 = r1.getClass()     // Catch: java.lang.Throwable -> L97
            java.lang.String r2 = r2.getSimpleName()     // Catch: java.lang.Throwable -> L97
            java.lang.StringBuilder r0 = r0.append(r2)     // Catch: java.lang.Throwable -> L97
            java.lang.String r2 = ": "
            java.lang.StringBuilder r0 = r0.append(r2)     // Catch: java.lang.Throwable -> L97
            java.lang.String r1 = r1.getMessage()     // Catch: java.lang.Throwable -> L97
            java.lang.StringBuilder r0 = r0.append(r1)     // Catch: java.lang.Throwable -> L97
            java.lang.String r0 = r0.toString()     // Catch: java.lang.Throwable -> L97
            if (r6 == 0) goto L96
            r6.disconnect()
        L96:
            return r0
        L97:
            r0 = move-exception
            r1 = r6
        L99:
            if (r1 == 0) goto L9e
            r1.disconnect()
        L9e:
            throw r0
        */
        throw new UnsupportedOperationException("Method not decompiled: local.kirara.launcher.MainActivity.testApi(java.lang.String):java.lang.String");
    }

    /* JADX INFO: Access modifiers changed from: private */
    public void writeMetadata(Uri uri, byte[] bArr) throws IOException {
        OutputStream outputStreamOpenOutputStream = getContentResolver().openOutputStream(uri, "wt");
        try {
            if (outputStreamOpenOutputStream == null) {
                throw new IOException("Could not open selected metadata for writing");
            }
            outputStreamOpenOutputStream.write(bArr);
            outputStreamOpenOutputStream.flush();
            if (outputStreamOpenOutputStream != null) {
                outputStreamOpenOutputStream.close();
            }
        } catch (Throwable th) {
            if (outputStreamOpenOutputStream != null) {
                try {
                    outputStreamOpenOutputStream.close();
                } catch (Throwable th2) {
                    th.addSuppressed(th2);
                }
            }
            throw th;
        }
    }

    /* JADX INFO: Access modifiers changed from: private */
    public void launchGame() {
        Intent intent = new Intent("android.intent.action.MAIN");
        intent.addCategory("android.intent.category.LAUNCHER");
        intent.setClassName(GAME_PACKAGE, GAME_ACTIVITY);
        intent.addFlags(268435456);
        startActivity(intent);
    }

    /* JADX INFO: Access modifiers changed from: private */
    public static byte[] readAll(InputStream inputStream) throws IOException {
        try {
            ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
            try {
                byte[] bArr = new byte[65536];
                while (true) {
                    int i = inputStream.read(bArr);
                    if (i == -1) {
                        break;
                    }
                    byteArrayOutputStream.write(bArr, 0, i);
                }
                byte[] byteArray = byteArrayOutputStream.toByteArray();
                byteArrayOutputStream.close();
                if (inputStream != null) {
                    inputStream.close();
                }
                return byteArray;
            } finally {
            }
        } catch (Throwable th) {
            if (inputStream != null) {
                try {
                    inputStream.close();
                } catch (Throwable th2) {
                    th.addSuppressed(th2);
                }
            }
            throw th;
        }
    }

    /* JADX INFO: Access modifiers changed from: private */
    public void showError(String str, Exception exc) {
        Log.e(TAG, str, exc);
        setStatus(str + "\n\n" + exc.getClass().getSimpleName() + ": " + exc.getMessage() + "\n\nLogcatタグ: " + TAG);
    }

    /* JADX INFO: Access modifiers changed from: private */
    public void setStatus(final String str) {
        runOnUiThread(new Runnable() { // from class: local.kirara.launcher.MainActivity.2
            @Override // java.lang.Runnable
            public void run() {
                MainActivity.this.statusView.setText(str);
            }
        });
    }
}
