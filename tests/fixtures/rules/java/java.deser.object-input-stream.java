import com.fasterxml.jackson.databind.ObjectMapper;
import java.beans.XMLDecoder;
import java.io.InputStream;
import java.io.ObjectInputStream;

class Sample {
    Object case0(InputStream input) throws Exception {
        // ruleid: java.deser.object-input-stream
        return new ObjectInputStream(input).readObject();
    }

    Object case1(InputStream input) throws Exception {
        // ruleid: java.deser.object-input-stream
        return new XMLDecoder(input).readObject();
    }

    Object case2(ObjectMapper mapper) throws Exception {
        // ruleid: java.deser.object-input-stream
        mapper.enableDefaultTyping();
        return null;
    }

    Object case3(ObjectMapper mapper, InputStream input) throws Exception {
        // ok: java.deser.object-input-stream
        return mapper.readValue(input, Sample.class);
    }
}
