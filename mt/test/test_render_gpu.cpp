#include "render_gpu/pipeline.h"
#include "render_gpu/mirror.h"
#include <cstdio>
#include <thread>
#include <cstring>
#include <chrono>

using namespace mts::render_gpu;

#define CHECK(x) do { if (!(x)) throw std::runtime_error(std::string("line ") + std::to_string(__LINE__) + ": " #x); } while (false)
namespace {
void check_exchange() {
    Exchange q;
    Frame f;
    for (uint64_t i=1;i<=4;++i) {
        f.sequence=i;
        f.births.resize(1);
        f.births[0].seed=static_cast<uint32_t>(i);
        CHECK(q.publish(f)==(i!=4));
    }
    CHECK(f.sequence==4 && f.births[0].seed==4);
    CHECK(!q.consume([](const Frame&){return false;}));
    for (uint64_t i=1;i<=3;++i)
        CHECK(q.consume([&](const Frame& s){return s.sequence==i && s.births[0].seed==i;}));
    CHECK(!q.consume([](const Frame&){return true;}));
    std::atomic<bool> failed{};
    std::thread producer([&]{
        Frame p;
        for (uint32_t i=0;i<100000;++i) {
            p.sequence=i;
            p.births.resize(1+i%11);
            for (auto& e:p.births) e.seed=i;
            while (!q.publish(p)) std::this_thread::yield();
        }
    });
    for (uint32_t i=0;i<100000;++i) {
        while (!q.consume([&](const Frame& s){
            if (s.sequence!=i || s.births.size()!=1+i%11) failed=true;
            for (auto& e:s.births) if (e.seed!=i) failed=true;
            return true;
        })) std::this_thread::yield();
    }
    producer.join();
    CHECK(!failed);
}

ComPtr<ID3D11Device> device;
ComPtr<ID3D11DeviceContext> ctx;
ComPtr<ID3D11Texture2D> target;
ComPtr<ID3D11RenderTargetView> rtv;

template<class T>
std::vector<T> read(ID3D11Buffer* src, size_t n) {
    D3D11_BUFFER_DESC d{};
    src->GetDesc(&d);
    CHECK(n*sizeof(T)<=d.ByteWidth);
    d.BindFlags=d.MiscFlags=d.StructureByteStride=0;
    d.Usage=D3D11_USAGE_STAGING;
    d.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    ComPtr<ID3D11Buffer> stage;
    CHECK(SUCCEEDED(device->CreateBuffer(&d,nullptr,&stage)));
    ctx->CopyResource(stage.Get(),src);
    D3D11_MAPPED_SUBRESOURCE m{};
    CHECK(SUCCEEDED(ctx->Map(stage.Get(),0,D3D11_MAP_READ,0,&m)));
    std::vector<T> out(n);
    std::memcpy(out.data(),m.pData,n*sizeof(T));
    ctx->Unmap(stage.Get(),0);
    return out;
}

uint32_t pixel(uint32_t x, uint32_t y) {
    D3D11_TEXTURE2D_DESC d{};
    target->GetDesc(&d);
    d.BindFlags=0;
    d.Usage=D3D11_USAGE_STAGING;
    d.CPUAccessFlags=D3D11_CPU_ACCESS_READ;
    ComPtr<ID3D11Texture2D> stage;
    CHECK(SUCCEEDED(device->CreateTexture2D(&d,nullptr,&stage)));
    ctx->CopyResource(stage.Get(),target.Get());
    D3D11_MAPPED_SUBRESOURCE m{};
    CHECK(SUCCEEDED(ctx->Map(stage.Get(),0,D3D11_MAP_READ,0,&m)));
    uint32_t rgba;
    std::memcpy(&rgba,static_cast<const char*>(m.pData)+y*m.RowPitch+4*x,4);
    ctx->Unmap(stage.Get(),0);
    return rgba;
}

Mesh setup(UINT width=128, UINT height=128, float size=.125f) {
    D3D11_TEXTURE2D_DESC d{};
    d.Width=width;
    d.Height=height;
    d.ArraySize=d.MipLevels=d.SampleDesc.Count=1;
    d.BindFlags=D3D11_BIND_RENDER_TARGET;
    d.Format=DXGI_FORMAT_R8G8B8A8_UNORM;
    CHECK(SUCCEEDED(device->CreateTexture2D(&d,nullptr,&target)));
    CHECK(SUCCEEDED(device->CreateRenderTargetView(target.Get(),nullptr,&rtv)));
    ctx->OMSetRenderTargets(1,rtv.GetAddressOf(),nullptr);
    D3D11_VIEWPORT vp{0,0,static_cast<float>(width),static_cast<float>(height),0,1};
    ctx->RSSetViewports(1,&vp);
    const float black[4]{};
    ctx->ClearRenderTargetView(rtv.Get(),black);
    const float v[]{-size,-size,0, 0,size,0, size,-size,0};
    const uint32_t indices[]{0,1,2};
    Mesh m{};
    D3D11_BUFFER_DESC desc{};
    desc.ByteWidth=sizeof(v);
    desc.BindFlags=D3D11_BIND_VERTEX_BUFFER;
    D3D11_SUBRESOURCE_DATA data{v,0,0};
    CHECK(SUCCEEDED(device->CreateBuffer(&desc,&data,&m.vertices)));
    desc.ByteWidth=sizeof(indices);
    desc.BindFlags=D3D11_BIND_INDEX_BUFFER;
    data.pSysMem=indices;
    CHECK(SUCCEEDED(device->CreateBuffer(&desc,&data,&m.indices)));
    m.index_count=3;
    return m;
}

Camera camera() {
    return {{{1,0,0,0},{0,1,0,0},{0,0,1,0},{0,0,0,1}},
            {{1,0,0,1},{-1,0,0,1},{0,1,0,1},{0,-1,0,1},{0,0,1,0},{0,0,-1,1}},
            {0,0,1,0},{1,0,0,0},{0,1,0,0}};
}

void exercise(Pipeline& p) {
    CHECK(!p.draw(0));
    Frame f;
    f.sequence=1;
    f.camera=camera();
    Ship s{{-.75f,0,.5f,.25f},{-.25f,0,.5f,.25f},{0,0,0,1},{0,0,0,-1},{1,0,0,1}};
    f.ships.push_back(s);
    for (unsigned i=1;i<605;++i) {
        s.from.x=s.to.x=(i%3==0 ? 1.25f : 1.5f);
        s.q1={0,0,1,0};
        s.tint.x=static_cast<float>(i);
        f.ships.push_back(s);
    }
    s.from.x=s.to.x=.5f;
    s.q1=s.q0;
    s.tint={0,1,0,1};
    f.ships.push_back(s);
    f.batches={{0,605,0,0},{605,1,0,0}};
    Particle a{{0,0,.25f,.1f},{.25f,0,0,-1},{0,0,1,.5f},1000,1,7,0};
    Particle b=a;
    b.position.z=.75f;
    b.tint={1,0,0,.5f};
    b.death_ms=500;
    f.births={a,b};
    CHECK(p.advance(f));
    CHECK(!p.advance(f));
    CHECK(!p.draw(-1) && !p.draw(1.1f));
    CHECK(p.draw(.5f));
    auto args=read<DrawArgs>(p.arguments(),3);
    CHECK(args[0].count==2 && args[0].indices==6 && args[1].count==202 && args[2].count==1);
    auto v=read<Instance>(p.instances(),606);
    CHECK(v[0].position.x==-.5f && v[0].orientation.w==1);
    for (unsigned i=1;i<=201;++i) {
        CHECK(v[i].tint.x==i*3);
        CHECK(std::abs(v[i].orientation.z-.70710678f)<1e-5f);
    }
    CHECK(v[605].position.x==.5f);
    CHECK(pixel(32,64)==0xff0000ffu);
    CHECK(pixel(96,64)==0xff00ff00u);
    const auto center=pixel(64,64);
    std::printf("[GPU] center=%08x visible=%u+%u\n",center,args[1].count,args[2].count);
    // 0.5 alpha hits the midpoint between two UNORM8 values.
    const auto blue = (center>>16)&255;
    CHECK((center&255)==64 && (center&0xff00)==0 && (blue==127 || blue==128));
    CHECK(p.draw(1));
    CHECK(read<Instance>(p.instances(),1)[0].position.x==-.25f);
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==2);
    f.sequence++;
    f.time_ms=500;
    f.births.clear();
    f.batches[1].first=604;
    CHECK(!p.advance(f));
    f.batches.clear();
    f.ships.clear();
    CHECK(p.advance(f) && p.draw(0));
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==1);
    auto live=read<Particle>(p.particles(),1)[0];
    CHECK(live.position.x==.125f && live.position.y==-.25f && live.velocity.y==-.5f && live.serial==0);
    f.sequence++;
    f.time_ms=1000;
    CHECK(p.advance(f) && p.draw(0));
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==0);

    f.sequence++;
    f.time_ms=1001;
    a.death_ms=2000;
    for (unsigned i=0;i<65536;++i) {
        a.position={3,0,float((i*31)%257)/512.f,.01f};
        a.seed=i;
        f.births.push_back(a);
    }
    CHECK(p.advance(f) && p.draw(.5f));
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==65536);
    auto keys=read<Key>(p.keys(),65536);
    auto particles=read<Particle>(p.particles(),65536);
    std::vector<bool> seen(65536);
    for (size_t i=0;i<keys.size();++i) {
        auto k=keys[i];
        CHECK(k.valid && k.slot<65536 && !seen[k.slot]);
        seen[k.slot]=true;
        CHECK(particles[k.slot].seed+2==k.serial && particles[k.slot].position.z==k.depth);
        if (i) CHECK(keys[i-1].depth>k.depth || (keys[i-1].depth==k.depth && keys[i-1].serial<k.serial));
    }
    f.sequence++;
    f.births.resize(1);
    CHECK(!p.advance(f));
    f.time_ms=2000;
    f.births[0].death_ms=3000;
    CHECK(p.advance(f) && p.draw(0));
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==1);
    CHECK(read<Key>(p.keys(),1)[0].serial==65538);

    f.sequence++;
    f.time_ms=3000;
    f.births.clear();
    f.events={{{0,0,.5f},Effect::explosion,{0,1,0},91},
              {{0,0,.5f},Effect::exhaust,{1,0,0},92}};
    CHECK(p.advance(f) && p.draw(0) && p.draw(1));
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==64);
    const auto effects=read<Particle>(p.particles(),64);
    for (const auto& e:effects) {
        CHECK(e.serial>=65539 && e.serial<65603);
        auto id=(e.serial-65539)/32;
        CHECK(e.effect==id && e.seed==91+id);
        CHECK(e.death_ms>=3300 && e.death_ms<=4500);
        if (id==1) CHECK(e.velocity.x<0);
    }
    f.sequence++;
    f.time_ms=3800;
    f.events.clear();
    CHECK(p.advance(f) && p.draw(1));
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==16);
    f.sequence++;
    f.time_ms=4500;
    CHECK(p.advance(f) && p.draw(1));
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==0);
}
uint32_t reference(const Frame& f, float alpha, const std::vector<Instance>& output) {
    uint32_t n=0;
    for (auto& s:f.ships) {
        bool keep=true;
        float x=std::lerp(s.from.x,s.to.x,alpha);
        float y=std::lerp(s.from.y,s.to.y,alpha);
        float z=std::lerp(s.from.z,s.to.z,alpha);
        for (auto p:f.camera.planes)
            if (p.x*x+p.y*y+p.z*z+p.w < -std::max(s.from.w,s.to.w)) keep=false;
        if (!keep) continue;
        CHECK(n<output.size());
        const auto& v=output[n++];
        auto within_tolerance=[](float a,float b){return std::abs(a-b)<.0001f*std::max(1.f,std::abs(a));};
        CHECK(within_tolerance(x,v.position.x) && within_tolerance(y,v.position.y) && within_tolerance(z,v.position.z));
        using namespace DirectX;
        auto vec=[](Vec4 q){return XMVectorSet(q.x,q.y,q.z,q.w);};
        auto q=XMQuaternionSlerp(vec(s.q0),vec(s.q1),alpha);
        CHECK(std::abs(std::abs(XMVectorGetX(XMVector4Dot(q,vec(v.orientation))))-1.f)<.00002f);
    }
    return n;
}

// One producer, one render thread. All GPU results are collected after the
// timed submissions. Synthetic geometry isolates submission/compute.
void benchmark(Pipeline& p, uint32_t ships) {
    constexpr size_t warmup=8, samples=64;
    auto query=[](D3D11_QUERY kind) {
        ComPtr<ID3D11Query> q;
        D3D11_QUERY_DESC d{kind,0};
        CHECK(SUCCEEDED(device->CreateQuery(&d,&q)));
        return q;
    };
    auto freq=query(D3D11_QUERY_TIMESTAMP_DISJOINT);
    std::array<ComPtr<ID3D11Query>,samples*3> ticks;
    for (auto& q:ticks) q=query(D3D11_QUERY_TIMESTAMP);
    Exchange exchange;
    std::jthread producer([&](std::stop_token stop){
        Frame f;
        for (uint32_t i=1;i<=samples+warmup;++i) {
            f.sequence=i;
            f.time_ms=16*i;
            f.camera=camera();
            f.ships.resize(ships);
            f.batches.clear();
            for (uint32_t start=0;start<ships;start+=1024)
                f.batches.push_back({start,std::min(1024u,ships-start),0,0});
            for (uint32_t j=0;j<ships;++j) {
                float x=(j%250)*.01f-1.25f;
                float y=(j/250)*(625.f/ships)-1.25f;
                f.ships[j]={{x,y,.5f,.006f},{x+.01f,y,.5f,.006f},{0,0,0,1},{0,0,1,0},{1,1,1,1}};
            }
            f.births.clear();
            if (i==1) {
                for (uint32_t j=0;j<65536;++j)
                    f.births.push_back({{(j%256)/128.f-1,(j/256)/128.f-1,(j%31)/32.f,.01f},
                        {.01f,0,0,0},{1,0,0,.25f},5000,0,j,0});
            }
            while (!exchange.publish(f)) {
                if (stop.stop_requested()) return;
                std::this_thread::yield();
            }
        }
    });
    using Clock=std::chrono::steady_clock;
    std::vector<double> submit,update,draw,whole;
    for (size_t i=0;i<warmup+samples;++i) {
        while (!exchange.consume([&](const Frame& f) {
            CHECK(f.sequence==i+1);
            const bool timed=i>=warmup;
            if (i==warmup) ctx->Begin(freq.Get());
            const auto index=timed ? (i-warmup)*3 : 0;
            if (timed) ctx->End(ticks[index].Get());
            auto start=Clock::now();
            CHECK(p.advance(f));
            if (timed) ctx->End(ticks[index+1].Get());
            CHECK(p.draw(.5f));
            if (timed) {
                ctx->End(ticks[index+2].Get());
                submit.push_back(std::chrono::duration<double,std::milli>(Clock::now()-start).count());
            }
            return true;
        })) std::this_thread::yield();
    }
    ctx->End(freq.Get());
    ctx->Flush();
    auto result=[](ID3D11Query* q, auto& v) {
        HRESULT hr;
        auto deadline=GetTickCount64()+15000;
        while ((hr=ctx->GetData(q,&v,sizeof(v),0))==S_FALSE) {
            CHECK(GetTickCount64()<deadline);
            Sleep(1);
        }
        CHECK(hr==S_OK);
    };
    D3D11_QUERY_DATA_TIMESTAMP_DISJOINT clock{};
    result(freq.Get(),clock);
    CHECK(!clock.Disjoint && clock.Frequency);
    for (size_t i=0;i<samples;++i) {
        UINT64 a,b,c;
        result(ticks[i*3].Get(),a);
        result(ticks[i*3+1].Get(),b);
        result(ticks[i*3+2].Get(),c);
        const double factor=1000./clock.Frequency;
        update.push_back((b-a)*factor);
        draw.push_back((c-b)*factor);
        whole.push_back((c-a)*factor);
    }
    CHECK(read<DrawArgs>(p.arguments(),1)[0].count==65536);
    std::printf("[BENCH] synthetic 1920x1080 ships=%u particles=65536 samples=%zu\n",ships,samples);
    auto print=[](const char* label,auto& values) {
        std::sort(values.begin(),values.end());
        std::printf("%s p50=%.3f p95=%.3f ms\n",label,values[31],values[60]);
    };
    print("CPU submit",submit);
    print("GPU upload + particles + sort",update);
    print("GPU cull + draw",draw);
    print("GPU both",whole);
}

void listen(Pipeline& p) {
    Mirror reader;
    CHECK(reader.ready());
    Frame f;
    uint64_t total=0, moved=0, visible=0;
    uint32_t frames=0;
    const auto deadline=GetTickCount64()+200000;
    while (frames<48 && GetTickCount64()<deadline) {
        if (!reader.receive(f)) {Sleep(2); continue;}
        if (f.ships.size()<1000) continue;
        CHECK(p.advance(f));
        total+=f.ships.size();
        for (const auto& s:f.ships)
            moved+=(s.from.x!=s.to.x || s.from.y!=s.to.y || s.from.z!=s.to.z);
        for (float alpha:{.5f,1.f}) {
            CHECK(p.draw(alpha));
            auto actual=read<DrawArgs>(p.arguments(),2)[1].count;
            auto expected=reference(f,alpha,read<Instance>(p.instances(),f.ships.size()));
            if (!frames || actual!=expected || frames%12==0) {
                std::printf("[LIVE] seq=%llu ships=%zu alpha=%.1f visible=%u ref=%u pos=(%.3f,%.3f,%.3f)\n",
                    f.sequence,f.ships.size(),alpha,actual,expected,
                    f.ships[0].to.x,f.ships[0].to.y,f.ships[0].to.z);
                std::fflush(stdout);
            }
            CHECK(actual==expected);
            visible+=actual;
        }
        ++frames;
    }
    std::printf("[LIVE] frames=%u poses=%llu moved=%llu visible_across_two_draws=%llu\n",frames,total,moved,visible);
    CHECK(frames==48 && moved && visible);
}
} // namespace

int main(int argc, char** argv) try {
    check_exchange();
    auto driver=argc>1 && std::strcmp(argv[1],"--warp")==0 ? D3D_DRIVER_TYPE_WARP : D3D_DRIVER_TYPE_HARDWARE;
    D3D_FEATURE_LEVEL level=D3D_FEATURE_LEVEL_11_0;
    auto create=[&] {
        return D3D11CreateDevice(nullptr,driver,nullptr,0,&level,1,D3D11_SDK_VERSION,&device,nullptr,&ctx);
    };
    if (FAILED(create())) {
        driver=D3D_DRIVER_TYPE_WARP;
        CHECK(SUCCEEDED(create()));
    }
    std::printf("[DEVICE] %s\n",driver==D3D_DRIVER_TYPE_WARP ? "WARP" : "hardware");
    Pipeline p(device.Get(),D3DCompile,{setup()});
    exercise(p);
    if (argc>1 && std::strcmp(argv[1],"--bench")==0) {
        for (uint32_t ships : {6000u,60000u}) {
            Pipeline run(device.Get(),D3DCompile,{setup(1920,1080,.004f)});
            benchmark(run,ships);
        }
    }
    if (argc>1 && std::strcmp(argv[1],"--listen")==0) {
        Pipeline live_pipeline(device.Get(),D3DCompile,{setup()});
        listen(live_pipeline);
    }
    CHECK(device->GetDeviceRemovedReason()==S_OK);
    std::puts("[PASS] triple buffer, frustum, pose, indirect pixels, pool, sort and capacity");
    return 0;
} catch (const std::exception& e) {
    std::fprintf(stderr,"[FAIL] %s\n",e.what());
    return 1;
}
