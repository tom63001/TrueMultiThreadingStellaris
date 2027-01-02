R"hlsl(
cbuffer Scene : register(b0) {
    float4 clipRows[4], planes[6], depthAxis, camRight, camUp;
    uint nowMs, births, serialBase;
    float dt;
    float alpha;
    uint stride, span, base;
}
struct Ship { float4 p0, p1, q0, q1, tint; };
struct Instance { float4 center, q, tint; };
struct Particle {
    float4 pos, vel, tint;
    uint death, effect, seed, serial;
};
struct Key { float depth; uint serial, slot, valid; };
StructuredBuffer<Ship> ships : register(t0);
StructuredBuffer<uint4> batches : register(t1);
StructuredBuffer<Particle> oldPool : register(t2);
StructuredBuffer<Particle> events : register(t3);
ByteAddressBuffer oldArgs : register(t4);
RWByteAddressBuffer args : register(u0);
RWStructuredBuffer<Instance> visible : register(u1);
RWStructuredBuffer<Particle> pool : register(u2);
RWStructuredBuffer<Key> keys : register(u3);

float4 slerp(float4 a, float4 b) {
    float d = dot(a,b);
    if (d < 0) b = -b;
    d = saturate(abs(d));
    if (d > .9995) return normalize(lerp(a,b,alpha));
    float t = acos(d);
    return normalize(a * sin((1-alpha)*t) + b * sin(alpha*t));
}

// One group owns each state-compatible run. Stable prefix scatter preserves
// equal-depth order and never crosses a batch boundary.
groupshared uint prefix[256], total;
[numthreads(256,1,1)]
void Cull(uint group : SV_GroupID, uint lane : SV_GroupIndex) {
    uint4 b = batches[group];
    if (lane == 0) total = 0;
    GroupMemoryBarrierWithGroupSync();
    for (uint block = 0; block < b.y; block += 256) {
        uint i = block + lane;
        Ship s = ships[b.x + min(i,b.y-1)];
        float4 p = lerp(s.p0,s.p1,alpha);
        p.w = max(s.p0.w,s.p1.w);
        bool keep = i < b.y;
        [unroll] for (uint j=0;j<6;++j)
            if (dot(planes[j],float4(p.xyz,1)) < -p.w) keep = false;
        prefix[lane] = keep ? 1 : 0;
        GroupMemoryBarrierWithGroupSync();
        [unroll] for (uint h=1;h<256;h*=2) {
            uint sum = prefix[lane];
            if (lane >= h) sum += prefix[lane-h];
            GroupMemoryBarrierWithGroupSync();
            prefix[lane] = sum;
            GroupMemoryBarrierWithGroupSync();
        }
        if (keep) {
            Instance v = {p,slerp(s.q0,s.q1),s.tint};
            visible[b.x + total + prefix[lane]-1] = v;
        }
        GroupMemoryBarrierWithGroupSync();
        if (lane == 0) total += prefix[255];
        GroupMemoryBarrierWithGroupSync();
    }
    if (lane == 0) args.Store(20*(group+1)+4,total);
}

// Slot zero in the indirect buffer belongs to particles. CPU admission
// guarantees room for every live particle and this tick's entire event list.
[numthreads(256,1,1)]
void Advance(uint i : SV_DispatchThreadID) {
    uint oldCount = oldArgs.Load(4);
    Particle p;
    if (i < oldCount) {
        p = oldPool[i];
        if (p.death <= nowMs) return;
        p.vel.y += p.vel.w*dt;
        p.pos.xyz += p.vel.xyz*dt;
    } else {
        if (i-oldCount >= births) return;
        p = events[i-oldCount];
        p.serial = serialBase + (i-oldCount);
    }
    uint outSlot;
    args.InterlockedAdd(4,1,outSlot);
    pool[outSlot] = p;
}

struct Spawn { float3 position; uint effect; float3 direction; uint seed; };
StructuredBuffer<Spawn> bursts : register(t8);

// A local random stream keeps effect variation independent of dispatch order.
float noise1(inout uint state) {
    state = 1664525u*state + 1013904223u;
    return float(state >> 8) * (1.0/16777216.0);
}
[numthreads(32,1,1)]
void Emit(uint eventId : SV_GroupID, uint lane : SV_GroupIndex) {
    Spawn e = bursts[eventId];
    uint rng = e.seed ^ ((lane+1)*2654435761u);
    float z = 2*noise1(rng)-1;
    float angle = 6.2831853*noise1(rng);
    float3 d = float3(sqrt(saturate(1-z*z))*float2(cos(angle),sin(angle)),z);
    float speed = .1 + noise1(rng)*.3;
    bool smoke = lane >= 24;
    bool exhaust = e.effect==1;
    float3 velocity = exhaust ? -e.direction*speed + d*.035 : d*speed;
    Particle p;
    p.pos = float4(e.position,smoke ? .025 : .008);
    p.vel = float4(velocity,smoke ? .04 : -.06);
    p.tint = smoke ? float4(.25,.22,.2,.28) :
        (exhaust ? float4(.2,.6,1,.7) : float4(1,.42,.07,.9));
    p.death = nowMs + (smoke ? 1100 : 300) + uint(400*noise1(rng));
    p.effect = e.effect;
    p.seed = e.seed;
    p.serial = serialBase + births + eventId*32 + lane;
    uint outSlot;
    args.InterlockedAdd(4,1,outSlot);
    pool[outSlot] = p;
}

StructuredBuffer<Particle> live : register(t5);
StructuredBuffer<Key> sorted : register(t6);
StructuredBuffer<Instance> poses : register(t7);

// Total order independent of atomic append order. Invalid padding comes last.
bool before(Key a, Key b) {
    if (a.valid != b.valid) return a.valid > b.valid;
    if (a.depth != b.depth) return a.depth > b.depth;
    return a.serial < b.serial;
}
groupshared Key tile[256];
void localMerge(uint i, uint lane, uint width, uint step) {
    for (uint h=step; h>0; h>>=1) {
        Key a = tile[lane], b = tile[lane ^ h];
        bool left = ((i & h)==0) == ((i & width)==0);
        bool swap = left ? before(b,a) : before(a,b);
        GroupMemoryBarrierWithGroupSync();
        if (swap) tile[lane] = b;
        GroupMemoryBarrierWithGroupSync();
    }
}
[numthreads(256,1,1)]
void SeedSort(uint i : SV_DispatchThreadID, uint lane : SV_GroupIndex) {
    Key k = {0,0,i,0};
    if (i < oldArgs.Load(4)) {
        Particle p = live[i];
        k.depth = dot(depthAxis,float4(p.pos.xyz,1));
        k.serial = p.serial;
        k.valid = 1;
    }
    tile[lane] = k;
    GroupMemoryBarrierWithGroupSync();
    for (uint w=2;w<=256;w*=2) localMerge(i,lane,w,w/2);
    keys[i] = tile[lane];
}
[numthreads(256,1,1)]
void Merge(uint i : SV_DispatchThreadID, uint lane : SV_GroupIndex) {
    if (stride >= 256) {
        uint j = i ^ stride;
        if (i < j) {
            Key a = keys[i], b = keys[j];
            if ((i & span)==0 ? before(b,a) : before(a,b)) {
                keys[i] = b;
                keys[j] = a;
            }
        }
    } else {
        tile[lane] = keys[i];
        GroupMemoryBarrierWithGroupSync();
        localMerge(i,lane,span,128);
        keys[i] = tile[lane];
    }
}
struct Vertex { float4 pos : SV_Position; float4 tint : COLOR; };
float4 project(float3 p) {
    float4 v = float4(p,1);
    return float4(dot(clipRows[0],v),dot(clipRows[1],v),dot(clipRows[2],v),dot(clipRows[3],v));
}
Vertex ShipVS(float3 local : POSITION, uint id : SV_InstanceID) {
    Instance v = poses[base+id];
    float3 t = 2*cross(v.q.xyz,local);
    float3 p = local + v.q.w*t + cross(v.q.xyz,t) + v.center.xyz;
    Vertex result = {project(p),v.tint};
    return result;
}
Vertex ParticleVS(uint corner : SV_VertexID, uint id : SV_InstanceID) {
    Particle p = live[sorted[id].slot];
    float3 x = (corner & 1) ? camRight.xyz : -camRight.xyz;
    float3 y = (corner & 2) ? camUp.xyz : -camUp.xyz;
    Vertex result = {project(p.pos.xyz + p.pos.w*(x+y)),p.tint};
    return result;
}
float4 ColorPS(Vertex v) : SV_Target { return v.tint; }
)hlsl"
