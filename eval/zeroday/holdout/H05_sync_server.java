import java.io.ObjectInputStream;
import java.net.ServerSocket;
import java.net.Socket;

public class SyncServer {

    private final SyncStore store;

    public SyncServer(SyncStore store) {
        this.store = store;
    }

    public void listen(int port) throws Exception {
        try (ServerSocket server = new ServerSocket(port)) {
            while (true) {
                Socket client = server.accept();
                try (ObjectInputStream in = new ObjectInputStream(client.getInputStream())) {
                    SyncBatch batch = (SyncBatch) in.readObject();
                    store.apply(batch);
                } catch (Exception e) {
                    System.err.println("sync failed: " + e.getMessage());
                } finally {
                    client.close();
                }
            }
        }
    }
}
