package org.example.matrixsdkprobe;

import android.app.Activity;
import android.app.Instrumentation;
import android.os.Bundle;
import android.system.Os;
import android.system.OsConstants;
import org.matrix.rustcomponents.sdk.ClientBuilder;

/** Generic official-SDK example: no network, session, private data or app code. */
public final class NativeProbeInstrumentation extends Instrumentation {
  @Override public void onCreate(Bundle arguments) {
    super.onCreate(arguments);
    start();
  }

  @Override public void onStart() {
    Bundle result = new Bundle();
    try {
      long pageSize = Os.sysconf(OsConstants._SC_PAGESIZE);
      if (pageSize != 16384L) throw new IllegalStateException("16 KiB emulator required");
      try (ClientBuilder builder = new ClientBuilder()) {
        // Normal constructor crosses the actual JNA/UniFFI boundary.
      }
      result.putString("sdkProbe", "PASS");
      result.putLong("pageSize", pageSize);
      result.putString("expectedSDKRelease", "26.12.17");
      finish(Activity.RESULT_OK, result);
    } catch (Throwable failure) {
      result.putString("sdkProbe", "FAIL");
      result.putString("errorClass", failure.getClass().getName());
      finish(Activity.RESULT_CANCELED, result);
    }
  }
}
