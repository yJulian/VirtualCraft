//! Protocol constants from VMware's `svga3d_cmd.h`, `svga3d_dx.h` and
//! `svga3d_types.h` (MIT licensed, as shipped with Linux and Mesa).

pub const INVALID_ID: u32 = u32::MAX;

/// `SVGAFifo3dCmdId`
pub mod cmd {
    pub const SURFACE_COPY: u32 = 1042;
    pub const SURFACE_STRETCHBLT: u32 = 1043;
    pub const SET_OTABLE_BASE: u32 = 1091;
    pub const READBACK_OTABLE: u32 = 1092;
    pub const DEFINE_GB_MOB: u32 = 1093;
    pub const DESTROY_GB_MOB: u32 = 1094;
    pub const UPDATE_GB_MOB_MAPPING: u32 = 1096;
    pub const DEFINE_GB_SURFACE: u32 = 1097;
    pub const DESTROY_GB_SURFACE: u32 = 1098;
    pub const BIND_GB_SURFACE: u32 = 1099;
    pub const COND_BIND_GB_SURFACE: u32 = 1100;
    pub const UPDATE_GB_IMAGE: u32 = 1101;
    pub const UPDATE_GB_SURFACE: u32 = 1102;
    pub const READBACK_GB_IMAGE: u32 = 1103;
    pub const READBACK_GB_SURFACE: u32 = 1104;
    pub const INVALIDATE_GB_IMAGE: u32 = 1105;
    pub const INVALIDATE_GB_SURFACE: u32 = 1106;
    pub const DEFINE_GB_CONTEXT: u32 = 1107;
    pub const DESTROY_GB_CONTEXT: u32 = 1108;
    pub const BIND_GB_CONTEXT: u32 = 1109;
    pub const READBACK_GB_CONTEXT: u32 = 1110;
    pub const INVALIDATE_GB_CONTEXT: u32 = 1111;
    pub const SET_OTABLE_BASE64: u32 = 1115;
    pub const BEGIN_GB_QUERY: u32 = 1116;
    pub const END_GB_QUERY: u32 = 1117;
    pub const WAIT_FOR_GB_QUERY: u32 = 1118;
    pub const NOP: u32 = 1119;
    pub const DEFINE_GB_SCREENTARGET: u32 = 1124;
    pub const DESTROY_GB_SCREENTARGET: u32 = 1125;
    pub const BIND_GB_SCREENTARGET: u32 = 1126;
    pub const UPDATE_GB_SCREENTARGET: u32 = 1127;
    pub const READBACK_GB_IMAGE_PARTIAL: u32 = 1128;
    pub const INVALIDATE_GB_IMAGE_PARTIAL: u32 = 1129;
    pub const BIND_GB_SURFACE_WITH_PITCH: u32 = 1132;
    pub const GB_MOB_FENCE: u32 = 1133;
    pub const DEFINE_GB_SURFACE_V2: u32 = 1134;
    pub const DEFINE_GB_MOB64: u32 = 1135;
    pub const REDEFINE_GB_MOB64: u32 = 1136;
    pub const NOP_ERROR: u32 = 1137;

    pub const DX_DEFINE_CONTEXT: u32 = 1143;
    pub const DX_DESTROY_CONTEXT: u32 = 1144;
    pub const DX_BIND_CONTEXT: u32 = 1145;
    pub const DX_READBACK_CONTEXT: u32 = 1146;
    pub const DX_INVALIDATE_CONTEXT: u32 = 1147;
    pub const DX_SET_SINGLE_CONSTANT_BUFFER: u32 = 1148;
    pub const DX_SET_SHADER_RESOURCES: u32 = 1149;
    pub const DX_SET_SHADER: u32 = 1150;
    pub const DX_SET_SAMPLERS: u32 = 1151;
    pub const DX_DRAW: u32 = 1152;
    pub const DX_DRAW_INDEXED: u32 = 1153;
    pub const DX_DRAW_INSTANCED: u32 = 1154;
    pub const DX_DRAW_INDEXED_INSTANCED: u32 = 1155;
    pub const DX_DRAW_AUTO: u32 = 1156;
    pub const DX_SET_INPUT_LAYOUT: u32 = 1157;
    pub const DX_SET_VERTEX_BUFFERS: u32 = 1158;
    pub const DX_SET_INDEX_BUFFER: u32 = 1159;
    pub const DX_SET_TOPOLOGY: u32 = 1160;
    pub const DX_SET_RENDERTARGETS: u32 = 1161;
    pub const DX_SET_BLEND_STATE: u32 = 1162;
    pub const DX_SET_DEPTHSTENCIL_STATE: u32 = 1163;
    pub const DX_SET_RASTERIZER_STATE: u32 = 1164;
    pub const DX_DEFINE_QUERY: u32 = 1165;
    pub const DX_DESTROY_QUERY: u32 = 1166;
    pub const DX_BIND_QUERY: u32 = 1167;
    pub const DX_SET_QUERY_OFFSET: u32 = 1168;
    pub const DX_BEGIN_QUERY: u32 = 1169;
    pub const DX_END_QUERY: u32 = 1170;
    pub const DX_READBACK_QUERY: u32 = 1171;
    pub const DX_SET_PREDICATION: u32 = 1172;
    pub const DX_SET_SOTARGETS: u32 = 1173;
    pub const DX_SET_VIEWPORTS: u32 = 1174;
    pub const DX_SET_SCISSORRECTS: u32 = 1175;
    pub const DX_CLEAR_RENDERTARGET_VIEW: u32 = 1176;
    pub const DX_CLEAR_DEPTHSTENCIL_VIEW: u32 = 1177;
    pub const DX_PRED_COPY_REGION: u32 = 1178;
    pub const DX_PRED_COPY: u32 = 1179;
    pub const DX_PRESENTBLT: u32 = 1180;
    pub const DX_GENMIPS: u32 = 1181;
    pub const DX_UPDATE_SUBRESOURCE: u32 = 1182;
    pub const DX_READBACK_SUBRESOURCE: u32 = 1183;
    pub const DX_INVALIDATE_SUBRESOURCE: u32 = 1184;
    pub const DX_DEFINE_SHADERRESOURCE_VIEW: u32 = 1185;
    pub const DX_DESTROY_SHADERRESOURCE_VIEW: u32 = 1186;
    pub const DX_DEFINE_RENDERTARGET_VIEW: u32 = 1187;
    pub const DX_DESTROY_RENDERTARGET_VIEW: u32 = 1188;
    pub const DX_DEFINE_DEPTHSTENCIL_VIEW: u32 = 1189;
    pub const DX_DESTROY_DEPTHSTENCIL_VIEW: u32 = 1190;
    pub const DX_DEFINE_ELEMENTLAYOUT: u32 = 1191;
    pub const DX_DESTROY_ELEMENTLAYOUT: u32 = 1192;
    pub const DX_DEFINE_BLEND_STATE: u32 = 1193;
    pub const DX_DESTROY_BLEND_STATE: u32 = 1194;
    pub const DX_DEFINE_DEPTHSTENCIL_STATE: u32 = 1195;
    pub const DX_DESTROY_DEPTHSTENCIL_STATE: u32 = 1196;
    pub const DX_DEFINE_RASTERIZER_STATE: u32 = 1197;
    pub const DX_DESTROY_RASTERIZER_STATE: u32 = 1198;
    pub const DX_DEFINE_SAMPLER_STATE: u32 = 1199;
    pub const DX_DESTROY_SAMPLER_STATE: u32 = 1200;
    pub const DX_DEFINE_SHADER: u32 = 1201;
    pub const DX_DESTROY_SHADER: u32 = 1202;
    pub const DX_BIND_SHADER: u32 = 1203;
    pub const DX_DEFINE_STREAMOUTPUT: u32 = 1204;
    pub const DX_DESTROY_STREAMOUTPUT: u32 = 1205;
    pub const DX_SET_STREAMOUTPUT: u32 = 1206;
    pub const DX_SET_COTABLE: u32 = 1207;
    pub const DX_READBACK_COTABLE: u32 = 1208;
    pub const DX_BUFFER_COPY: u32 = 1209;
    pub const DX_TRANSFER_FROM_BUFFER: u32 = 1210;
    pub const DX_SURFACE_COPY_AND_READBACK: u32 = 1211;
    pub const DX_MOVE_QUERY: u32 = 1212;
    pub const DX_BIND_ALL_QUERY: u32 = 1213;
    pub const DX_READBACK_ALL_QUERY: u32 = 1214;
    pub const DX_PRED_TRANSFER_FROM_BUFFER: u32 = 1215;
    pub const DX_MOB_FENCE_64: u32 = 1216;
    pub const DX_BIND_ALL_SHADER: u32 = 1217;
    pub const DX_HINT: u32 = 1218;
    pub const DX_BUFFER_UPDATE: u32 = 1219;
    pub const DX_SET_VS_CONSTANT_BUFFER_OFFSET: u32 = 1220;
    pub const DX_SET_CS_CONSTANT_BUFFER_OFFSET: u32 = 1225;
    pub const DX_COND_BIND_ALL_SHADER: u32 = 1226;
    pub const DX_GROW_COTABLE: u32 = 1237;
    pub const DEFINE_GB_SURFACE_V3: u32 = 1239;
    pub const WHOLE_SURFACE_COPY: u32 = 1244;
    pub const UPDATE_GB_SCREENTARGET_V2: u32 = 1266;
    pub const DEFINE_GB_SURFACE_V4: u32 = 1267;
    pub const DX_DEFINE_DEPTHSTENCIL_VIEW_V2: u32 = 1272;
    pub const DX_DEFINE_RASTERIZER_STATE_V2: u32 = 1288;
}

/// `SVGA3dSurfaceAllFlags`
pub mod surface_flags {
    pub const CUBEMAP: u64 = 1 << 0;
    pub const HINT_INDEXBUFFER: u64 = 1 << 3;
    pub const HINT_VERTEXBUFFER: u64 = 1 << 4;
    pub const HINT_TEXTURE: u64 = 1 << 5;
    pub const HINT_RENDERTARGET: u64 = 1 << 6;
    pub const HINT_DEPTHSTENCIL: u64 = 1 << 7;
    pub const AUTOGENMIPMAPS: u64 = 1 << 10;
    pub const VOLUME: u64 = 1 << 15;
    pub const SCREENTARGET: u64 = 1 << 16;
    pub const ONE_D: u64 = 1 << 18;
    pub const ARRAY: u64 = 1 << 19;
    pub const BIND_VERTEX_BUFFER: u64 = 1 << 20;
    pub const BIND_INDEX_BUFFER: u64 = 1 << 21;
    pub const BIND_CONSTANT_BUFFER: u64 = 1 << 22;
    pub const BIND_SHADER_RESOURCE: u64 = 1 << 23;
    pub const BIND_RENDER_TARGET: u64 = 1 << 24;
    pub const BIND_DEPTH_STENCIL: u64 = 1 << 25;
    pub const BIND_STREAM_OUTPUT: u64 = 1 << 26;
    pub const MULTISAMPLE: u64 = 1 << 32;

    pub const BUFFER_BINDS: u64 = BIND_VERTEX_BUFFER | BIND_INDEX_BUFFER | BIND_CONSTANT_BUFFER | BIND_STREAM_OUTPUT;
}

/// `SVGA3dResourceType`
pub mod resource {
    pub const BUFFER: u32 = 1;
    pub const TEXTURE1D: u32 = 2;
    pub const TEXTURE2D: u32 = 3;
    pub const TEXTURE3D: u32 = 4;
    pub const TEXTURECUBE: u32 = 5;
    pub const BUFFEREX: u32 = 6;
}

/// `SVGA3dShaderType`, 1-based; DX10 has VS, PS and GS.
pub mod shader_type {
    pub const VS: u32 = 1;
    pub const PS: u32 = 2;
    pub const GS: u32 = 3;
    pub const HS: u32 = 4;
    pub const DS: u32 = 5;
    pub const CS: u32 = 6;
    /// Number of shader stages (`SVGA3D_NUM_SHADERTYPE`).
    pub const COUNT: usize = 6;
}

/// `SVGACOTableType`
pub const COTABLE_COUNT: usize = 12;

/// `SVGA3dQueryType`
pub mod query {
    pub const OCCLUSION: u32 = 0;
    pub const TIMESTAMP: u32 = 1;
    pub const TIMESTAMPDISJOINT: u32 = 2;
    pub const PIPELINESTATS: u32 = 3;
    pub const OCCLUSIONPREDICATE: u32 = 4;
    pub const STREAMOUTPUTSTATS: u32 = 5;
    pub const STREAMOVERFLOWPREDICATE: u32 = 6;
    pub const OCCLUSION64: u32 = 7;

    /// `SVGA3dQueryState`
    pub const STATE_SUCCEEDED: u32 = 1;
}

/// D3D10/11 limits the DX contexts follow.
pub const MAX_VERTEX_BUFFERS: usize = 32;
pub const MAX_RENDER_TARGETS: usize = 8;
pub const MAX_SRVIEWS: usize = 128;
pub const MAX_CONSTBUFFERS: usize = 16;
pub const MAX_SAMPLERS: usize = 16;
pub const MAX_VIEWPORTS: usize = 16;
pub const MAX_INPUT_ELEMENTS: usize = 32;
pub const MAX_SO_TARGETS: usize = 4;
/// Largest constant buffer binding (4096 float4 constants).
pub const MAX_CONSTBUF_BINDING_SIZE: u32 = 4096 * 16;
