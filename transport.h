/*
    This file is part of tgl-library

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License as published by the Free Software Foundation; either
    version 2.1 of the License, or (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with this library; if not, write to the Free Software Foundation,
    Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA
*/

#ifndef __TGL_TRANSPORT_H__
#define __TGL_TRANSPORT_H__

struct tgl_transport;

struct tgl_transport *tgl_transport_new (int type, int dc_id);
void tgl_transport_free (struct tgl_transport *t);
int tgl_transport_init_bytes (struct tgl_transport *t, unsigned char out[64]);
int tgl_transport_encode (struct tgl_transport *t, const void *payload, int len, unsigned char *out, int out_cap);
int tgl_transport_decrypt (struct tgl_transport *t, unsigned char *data, int len);
int tgl_transport_parse_frame (struct tgl_transport *t, const unsigned char *buf, int len,
                               int *consumed, const unsigned char **payload, int *payload_len);

#endif
