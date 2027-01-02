# D3D11 渲染快照实验

游戏内的改动和独立 GPU 实验可以分开开关。只有第一项会改变游戏窗口的绘制提交。

## 游戏内矩阵上传

4.6.2（9281）沿用 `MTS_OPT_MESH_DYN_CB=1`、`MTS_OPT_MESH_PIPELINE=1`、`MTS_OPT_MESH_INSTANCE=1`。保持 `MTS_OPT_MESH_PIPELINE_MODE=inorder` 和 `MTS_OPT_MESH_PIPELINE_ALLOW_Z_EQUAL_REORDER=0`。不需要打开镜像。

[网格实现](../opt_mesh_pipeline.cpp)把最多 64 个实例批次的矩阵打包进一次映射。每个批次保留自己的材质、纹理、着色器、b1 尾部、深度状态及提交顺序。不同批次的起始地址按 256 字节对齐。单个物体和无法派生着色器的物体仍走原绘制分支。上传失败时该次绘制回退。已经提交的切片由 D3D11 动态环的 DISCARD / NO_OVERWRITE 规则保护。禁止跨透明、骨骼等原有屏障复用。

探针的 `ring_uploads` 记录实际映射次数，`ring_matrices_uploaded` 包括批次间的对齐填充和预备后回退的切片。核对物体数量应看 `inst_instances_emitted`。两个 `MTS_OPT_MESH_*_VERIFY` 开关会读回 GPU 数据，只用于诊断。

## 独立渲染进程

[快照结构](frame.h)和[渲染器](pipeline.h)支持 Windows x64 D3D11 FL11.0。渲染进程独占设备和即时上下文。使用[着色器](shaders.inl)完成稳定可见列表、四元数最短弧插值、粒子池更新、按深度排序和间接绘制。静态 D3D 库只链接到测试程序。

从仓库根目录执行以下命令。最后一条使用独立进程收取游戏数据，需要游戏侧配合。

```powershell
& .github/Scripts/build_isolated_test.ps1 -Test test_render_gpu
& .github/Scripts/build_isolated_test.ps1 -Test test_render_gpu -TestArgs '--warp'
& .github/Scripts/build_isolated_test.ps1 -Test test_render_gpu -TestArgs '--bench'
& .github/Scripts/build_isolated_test.ps1 -Test test_render_gpu -TestArgs '--listen' -TimeoutSec 240
```

- 普通测试检查缓冲区、排序、满载、粒子死亡、重复绘制、等深次序以及实际渲染像素。硬件不可用时自动尝试 WARP。
- `--bench` 中生产者和渲染线程通过三槽队列传递 6,000 或 60,000 条记录，另有 65,536 个常驻粒子。每组预热 8 帧，记录 64 帧。GPU 时间戳包含命令间空隙。目标为 1920 × 1080 离屏缓冲区，使用单三角形网格与纯色四边形，未包含游戏模型、UI、后处理或展示。
- `--listen` 需要先启动接收端，再用本次 DLL 启动本地单人游戏。只给该游戏进程设置 `MTS_RENDER_GPU_MIRROR=1`，启用 S9 战斗和 S9D 管理器更新。进入千艘以上的会战并取消暂停。程序在 200 秒内取 48 份快照，每份按 0.5 和 1.0 两个插值系数对照 CPU。无需保存或分发任何游戏资源。接收端退出后重启游戏才能重新连接。

[发布端](../opt_s9d_sys3d_render.cpp)在既有的舰船图形管理器更新中复制完整句柄、实体局部矩阵、所在星系、相机 VP 矩阵。仅在显式启用时写入本机当前会话的命名共享内存 `Local\MTS_9281_RenderFrames_v1`。使用者应在可信桌面上运行。无接收端或三槽均忙时游戏继续执行，镜像可能跳帧。跨星系、断帧和句柄变化时[接收端](mirror.h)重置插值历史。原版模拟及四叉树仍更新所有对象，镜像的单位球、代理几何和纯色材质只用来验证数据传递与算法。

## 接口约束

- [`mts::render_gpu::Exchange`](frame.h) 是进程内单生产者、单消费者的有序队列。发布成功后复用旧向量，生产者须重写所有字段。发布失败保留待发数据，调用者负责重试。跨进程镜像只传姿态，不承载不可丢失的事件。
- [`mts::render_gpu::Pipeline::advance`](pipeline.h) 接受递增序号、单调毫秒时间、连续无重叠的批次、有限数值、单位四元数及规范化平面。当前材质编号为 0。初始粒子和 32 字节事件可混用。每个内置爆炸或尾焰事件在 GPU 生成 32 个粒子。按同帧最长寿命保守预留空间，超限时在提交前拒收整帧。调用者需要处理拒收并在时间或序号溢出前重建场景。
- [`mts::render_gpu::Pipeline::draw`](pipeline.h) 可重复绘制最后一次成功接收的数据。调用方绑定并清理渲染目标、深度缓冲、视口和光栅化状态。测试读回在渲染器之外。不能把此接口直接传入游戏共享的即时上下文。
- 游戏侧仍需保留 [CPU 粒子更新](../opt_particle_update.cpp)。其排序按发射器分阶段交换两种记录，结果会被后续 CPU 操作读取。独立渲染器的全排序、测试特效和力模型尚未获得游戏语义等价证明。
