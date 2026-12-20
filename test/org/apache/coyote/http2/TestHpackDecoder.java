/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests the decoding of HTTP/2 header field values performed by the HPACK decoder for string literals that are
 * <b>not</b> Huffman encoded.
 */
public class TestHpackDecoder {

    /*
     * A field value byte in the range 0x80 to 0xFF is obs-text. It must be treated as an unsigned value. If the byte is
     * sign extended when it is widened to a char the resulting character is outside the BMP Latin-1 range and the value
     * seen by the application does not match the value sent on the wire.
     */
    @Test
    public void testObsTextFieldValueNotSignExtended() throws Exception {
        String[] header = doDecode(new byte[] { 'x', '-', 't', 'e', 's', 't' }, new byte[] { (byte) 0xE9 });

        Assert.assertEquals("x-test", header[0]);
        Assert.assertEquals(1, header[1].length());
        Assert.assertEquals(0xE9, header[1].charAt(0));
    }


    /*
     * As above but with the obs-text byte in the middle of the field value.
     */
    @Test
    public void testObsTextFieldValueNotSignExtendedMidValue() throws Exception {
        String[] header =
                doDecode(new byte[] { 'x', '-', 't', 'e', 's', 't' }, new byte[] { 'a', (byte) 0xE9, (byte) 0xFF, 'b' });

        Assert.assertEquals("x-test", header[0]);
        Assert.assertEquals(4, header[1].length());
        Assert.assertEquals('a', header[1].charAt(0));
        Assert.assertEquals(0xE9, header[1].charAt(1));
        Assert.assertEquals(0xFF, header[1].charAt(2));
        Assert.assertEquals('b', header[1].charAt(3));
    }


    /**
     * Decodes a single "Literal Header Field without Indexing - New Name" entry where neither the field name nor the
     * field value is Huffman encoded.
     */
    private String[] doDecode(byte[] name, byte[] value) throws HpackException {
        ByteBuffer buffer = ByteBuffer.allocate(name.length + value.length + 8);
        // Literal Header Field without Indexing - New Name
        buffer.put((byte) 0x00);
        // Field name. Top bit clear so not Huffman encoded.
        buffer.put((byte) name.length);
        buffer.put(name);
        // Field value. Top bit clear so not Huffman encoded.
        buffer.put((byte) value.length);
        buffer.put(value);
        buffer.flip();

        HpackDecoder decoder = new HpackDecoder();
        HeaderCollector collector = new HeaderCollector();
        decoder.setHeaderEmitter(collector);
        decoder.decode(buffer);

        return new String[] { collector.name, collector.value };
    }


    private static class HeaderCollector implements HpackDecoder.HeaderEmitter {

        private String name;
        private String value;

        @Override
        public void emitHeader(String name, String value) {
            this.name = name;
            this.value = value;
        }

        @Override
        public void setHeaderException(StreamException streamException) {
            // NO-OP
        }

        @Override
        public void validateHeaders() throws StreamException {
            // NO-OP
        }
    }
}
