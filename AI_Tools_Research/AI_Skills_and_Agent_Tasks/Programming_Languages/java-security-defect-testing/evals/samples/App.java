package plant.samples;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.webkit.WebView;

class PumpReceiver extends BroadcastReceiver {
    private PumpClient pumpClient;

    @Override
    public void onReceive(Context context, Intent intent) {
        pumpClient.start();                                               // EXPECT JAVA-AND-07 JAVA-SAF-14
    }

    interface PumpClient {
        void start();
    }
}

class PlantScreen extends Activity {
    void tell(int level) {
        Intent i = new Intent("plant.LEVEL");
        i.putExtra("level", level);
        sendBroadcast(i);                                                 // EXPECT JAVA-AND-02
    }

    void page(WebView view) {
        view.getSettings().setJavaScriptEnabled(true);                    // EXPECT JAVA-AND-03
        view.loadUrl("https://plant.example");
    }

    SharedPreferences shared(Context c) {
        return c.getSharedPreferences("plant", Context.MODE_WORLD_READABLE);      // EXPECT JAVA-AND-04 JAVA-RES-04
    }

    void remember(SharedPreferences p, String userPassword) {
        p.edit().putString("password", userPassword).apply();             // EXPECT JAVA-AND-08
    }

    PendingIntent later(Context c) {
        return PendingIntent.getActivity(c, 0, new Intent(c, PlantScreen.class), 0);      // EXPECT JAVA-AND-09
    }

    void link(Settings settings) {
        Uri u = getIntent().getData();
        settings.setServer(u.getQueryParameter("server"));                // EXPECT JAVA-AND-10 JAVA-NUL-02
    }

    interface Settings {
        void setServer(String s);
    }
}
