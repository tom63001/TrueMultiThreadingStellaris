// Optional, single-TU interface audit. Keep these facts out of the Phase 1.5
// site key and deduplication logic. One occurrence is one AST reference.
class SdkInterfaceVisitor
    : public clang::RecursiveASTVisitor<SdkInterfaceVisitor> {
  using Base = clang::RecursiveASTVisitor<SdkInterfaceVisitor>;
  using Object = llvm::json::Object;
  TuSemanticAnalyzer &A;
  const std::string Module, Header, Prefix;
  std::set<const clang::ValueDecl *> Instances, Bound, Called;
  std::set<const clang::Expr *> Classified;
  std::map<std::string, clang::SourceLocation> DependentMembers;
  std::map<const clang::ValueDecl *, std::string> Values;
  std::set<const clang::ValueDecl *> Used, CalledSlots;
  std::set<const clang::TypedefNameDecl *> Prototypes, UsedPrototypes;

  Object location(clang::SourceLocation Loc) const {
    auto L = A.getLocInfo(Loc);
    return Object{{"file", normalizePosixPath(L.File)}, {"line", L.Line},
                  {"col", L.Col}};
  }

  void error(clang::SourceLocation Loc, llvm::StringRef Message) {
    auto O = location(Loc);
    O["message"] = Message.str();
    O["target_id"] = A.TargetId;
    O["tu"] = A.TuOut.File;
    A.Report.InterfaceErrors.push_back(std::move(O));
  }

  Object fact(llvm::StringRef Kind, const clang::NamedDecl *D,
              clang::QualType Type, clang::SourceLocation Loc) const {
    auto O = location(Loc);
    O["tu"] = A.TuOut.File;
    O["target_id"] = A.TargetId;
    O["module"] = Module;
    O["kind"] = Kind.str();
    O["qualified_name"] = D->getQualifiedNameAsString();
    O["canonical_type"] = Type.getCanonicalType().getAsString();
    return O;
  }

  // Neither a matching basename nor the same desugared type establishes
  // provenance. Check the physical file as well as the enclosing namespace.
  bool adopted(const clang::NamedDecl *D) {
    auto Q = D->getQualifiedNameAsString();
    auto Loc = D->getLocation();
    const auto File = A.SM.getFilename(A.SM.getExpansionLoc(Loc));
    if (!llvm::StringRef(Q).starts_with(Prefix)) {
      if (llvm::StringRef(Q).starts_with("mts::sdk::") &&
          llvm::StringRef(Q).contains("::" + Module + "::"))
        error(Loc, "interface namespace belongs to another target");
      return false;
    }
    if (!llvm::sys::fs::equivalent(File, A.NormRepoRoot + "/" + Header)) {
      error(Loc, "interface declaration outside the adopted header");
      return false;
    }
    return true;
  }

  const clang::TypedefNameDecl *prototype(clang::QualType Type) const {
    if (!Type->isFunctionPointerType())
      return nullptr;
    auto *T = Type->getAs<clang::TypedefType>();
    if (!T || !Prototypes.count(T->getDecl()))
      return nullptr;
    return T->getDecl();
  }

  const clang::TypedefNameDecl *alias(const clang::ValueDecl *D) const {
    return D ? prototype(D->getType()) : nullptr;
  }

  static const clang::ValueDecl *decl(const clang::Expr *E) {
    if (!E)
      return nullptr;
    if (auto *R = llvm::dyn_cast<clang::DeclRefExpr>(E))
      return R->getDecl();
    if (auto *M = llvm::dyn_cast<clang::MemberExpr>(E))
      return M->getMemberDecl();
    return nullptr;
  }

  void instance(const clang::ValueDecl *D) {
    if (auto *T = alias(D)) {
      Instances.insert(D);
      UsedPrototypes.insert(T);
      auto O = fact("instance", T, D->getType(), D->getLocation());
      O["instance"] = D->getQualifiedNameAsString();
      A.Report.InterfaceFacts.push_back(std::move(O));
    }
  }

  void use(const clang::Expr *E) {
    if (Classified.count(E))
      return;
    auto *D = decl(E);
    if (auto *T = alias(D)) {
      auto O = fact("use", T, D->getType(), E->getExprLoc());
      O["instance"] = D->getQualifiedNameAsString();
      O["expression"] = A.getExprSourceText(E);
      A.Report.InterfaceFacts.push_back(std::move(O));
    } else if (auto It = Values.find(D); It != Values.end()) {
      Used.insert(D);
      A.Report.InterfaceFacts.push_back(
          fact(It->second + "_use", D, D->getType(), E->getExprLoc()));
    }
  }

  const clang::ValueDecl *unit(const clang::Expr *E, llvm::StringRef Method,
                               llvm::StringRef Kind) const {
    const auto *Call = llvm::dyn_cast_or_null<clang::CXXMemberCallExpr>(
        stripParensAndImplicit(E));
    if (!Call || !Call->getMethodDecl() ||
        Call->getMethodDecl()->getNameAsString() != Method)
      return nullptr;
    auto *D = decl(stripParensAndImplicit(Call->getImplicitObjectArgument()));
    auto It = Values.find(D);
    return It != Values.end() && It->second == Kind ? D : nullptr;
  }

  // Pilot form: cast<Fn>(vtbl[slot.slot()])(sub). Resolve both uses of sub
  // to the same variable, then follow its initializer to the typed offset.
  void slotCall(const clang::CallExpr *C, const clang::TypedefNameDecl *T) {
    const auto *Index = llvm::dyn_cast<clang::ArraySubscriptExpr>(
        stripAllCasts(C->getCallee()));
    const auto *Slot = Index ? unit(Index->getIdx(), "slot", "slot") : nullptr;
    const auto *Table = Index ? llvm::dyn_cast_or_null<clang::VarDecl>(
        decl(stripParensAndImplicit(Index->getBase()))) : nullptr;
    const auto *Load = Table ? llvm::dyn_cast_or_null<clang::UnaryOperator>(
        stripParensAndImplicit(Table->getInit())) : nullptr;
    const auto *Sub = C->getNumArgs() ? llvm::dyn_cast_or_null<clang::VarDecl>(
        decl(stripParensAndImplicit(C->getArg(0)))) : nullptr;
    const auto *Add = Sub ? llvm::dyn_cast_or_null<clang::BinaryOperator>(
        stripParensAndImplicit(Sub->getInit())) : nullptr;
    const auto *Offset = Add && Add->getOpcode() == clang::BO_Add
                             ? unit(Add->getRHS(), "bytes", "byte_offset")
                             : nullptr;
    if (!Slot || !Offset || !Load || Load->getOpcode() != clang::UO_Deref ||
        decl(stripAllCasts(Load->getSubExpr())) != Sub) {
      error(C->getBeginLoc(), "unresolved slot or receiver identity");
      return;
    }
    UsedPrototypes.insert(T);
    CalledSlots.insert(Slot);
    auto O = fact("slot_call", T, T->getUnderlyingType(), C->getBeginLoc());
    O["slot_name"] = Slot->getQualifiedNameAsString();
    O["receiver_name"] = Offset->getQualifiedNameAsString();
    O["receiver_base"] = A.getExprSourceText(Add->getLHS());
    O["pointer_bytes"] = A.Ctx.getTypeSizeInChars(A.Ctx.VoidPtrTy).getQuantity();
    O["arguments"] = arguments(C);
    A.Report.InterfaceFacts.push_back(std::move(O));
  }

  llvm::json::Array arguments(const clang::CallExpr *C) const {
    llvm::json::Array Args;
    for (unsigned I = 0; I < C->getNumArgs(); ++I) {
      const auto *Arg = C->getArg(I);
      const auto *Raw = stripAllCasts(Arg);
      auto O = location(Arg->getBeginLoc());
      O["index"] = I;
      O["expression"] = A.getExprSourceText(Arg);
      O["canonical_type"] = Raw->getType().getCanonicalType().getAsString();
      O["converted_type"] = Arg->getType().getCanonicalType().getAsString();
      Args.push_back(std::move(O));
    }
    return Args;
  }

public:
  explicit SdkInterfaceVisitor(TuSemanticAnalyzer &Analyzer)
      : A(Analyzer), Module(A.Report.InterfaceModule),
        Header("mt/sdk/include/mts_sdk/" + A.TargetId + "/" + Module + ".h"),
        Prefix("mts::sdk::" + A.TargetId + "::" + Module + "::") {}

  bool TraverseDecl(clang::Decl *D) {
    if (D && D->getLocation().isValid() && !A.isUserSourceLoc(D->getLocation()))
      return true;
    return Base::TraverseDecl(D);
  }

  // The ordinary RAV visits the generic pattern only. Visit each instantiated
  // body instead, so a dependent object.member() resolves to its FieldDecl.
  bool TraverseLambdaExpr(clang::LambdaExpr *E) {
    auto *T = E->getDependentCallOperator();
    if (!T || T->spec_begin() == T->spec_end())
      return Base::TraverseLambdaExpr(E);
    for (unsigned I = 0; I < E->capture_size(); ++I)
      if (E->capture_begin()[I].isExplicit())
        TraverseLambdaCapture(E, E->capture_begin() + I, E->capture_init_begin()[I]);
    for (auto *F : T->specializations())
      if (auto *Body = F->getBody())
        TraverseStmt(Body);
    return true;
  }

  bool VisitCXXDependentScopeMemberExpr(clang::CXXDependentScopeMemberExpr *E) {
    DependentMembers.emplace(E->getMember().getAsString(), E->getMemberLoc());
    return true;
  }

  bool VisitTypedefNameDecl(clang::TypedefNameDecl *D) {
    if (!adopted(D))
      return true;
    auto Type = D->getUnderlyingType();
    const auto *Fn = Type->isFunctionPointerType()
                         ? Type->getPointeeType()->getAs<clang::FunctionProtoType>()
                         : nullptr;
    if (!Fn) {
      error(D->getLocation(), "expected function pointer prototype");
      return true;
    }
    Prototypes.insert(D);
    auto O = fact("prototype", D, Type, D->getLocation());
    O["calling_convention"] =
        clang::FunctionType::getNameForCallConv(Fn->getCallConv()).str();
    O["return_type"] = Fn->getReturnType().getCanonicalType().getAsString();
    llvm::json::Array Params;
    for (auto P : Fn->param_types())
      Params.push_back(P.getCanonicalType().getAsString());
    O["parameter_types"] = std::move(Params);
    O["variadic"] = Fn->isVariadic();
    A.Report.InterfaceFacts.push_back(std::move(O));
    return true;
  }

  bool VisitVarDecl(clang::VarDecl *D) {
    if (llvm::isa<clang::ParmVarDecl>(D))
      return true;
    if (!adopted(D)) {
      instance(D);
      return true;
    }
    std::string Kind;
    if (const auto *R = D->getType()->getAsCXXRecordDecl()) {
      auto Name = R->getQualifiedNameAsString();
      if (Name == "mts::sdk::ByteOffset")
        Kind = "byte_offset";
      else if (Name == "mts::sdk::VtableSlot")
        Kind = "slot";
      else if (Name == "mts::sdk::FuncRva")
        Kind = "rva";
    } else if (D->getType()->isUnsignedIntegerType() &&
               A.Ctx.getTypeSize(D->getType()) == 32) {
      Kind = "rva";
    }
    auto Value = evalConstInt(D->getInit(), A.Ctx);
    if (Kind.empty() || !D->isInline() || !D->isConstexpr() || !Value ||
        *Value < 0 || (Kind == "rva" && *Value == 0) || *Value > UINT32_MAX) {
      error(D->getLocation(), "unresolved or invalid inline constexpr interface value");
      return true;
    }
    Values.emplace(D, Kind);
    auto O = fact(Kind, D, D->getType(), D->getLocation());
    O["int_value"] = *Value;
    A.Report.InterfaceFacts.push_back(std::move(O));
    return true;
  }

  bool VisitFieldDecl(clang::FieldDecl *D) {
    instance(D);
    return true;
  }
  bool VisitDeclRefExpr(clang::DeclRefExpr *E) {
    use(E);
    return true;
  }
  bool VisitMemberExpr(clang::MemberExpr *E) {
    use(E);
    return true;
  }

  bool VisitCallExpr(clang::CallExpr *C) {
    auto *Written = stripParensAndImplicit(C->getCallee());
    if (auto *Cast = llvm::dyn_cast<clang::CXXReinterpretCastExpr>(Written)) {
      if (auto *T = prototype(Cast->getTypeAsWritten())) {
        slotCall(C, T);
        return true;
      }
    }
    auto *Callee = stripAllCasts(C->getCallee());
    auto *D = decl(Callee);
    if (auto *T = alias(D)) {
      Classified.insert(Callee);
      Called.insert(D);
      auto O = fact("call", T, D->getType(), C->getBeginLoc());
      O["instance"] = D->getQualifiedNameAsString();
      O["expression"] = A.getExprSourceText(Callee);
      O["arguments"] = arguments(C);
      A.Report.InterfaceFacts.push_back(std::move(O));
      return true;
    }

    const clang::ValueDecl *Rva = nullptr, *Out = nullptr;
    const clang::Expr *OutExpr = nullptr;
    unsigned RvaIndex = 0, OutIndex = 0, RvaCount = 0, OutCount = 0;
    for (unsigned I = 0; I < C->getNumArgs(); ++I) {
      auto *Arg = stripAllCasts(C->getArg(I));
      auto *V = decl(Arg);
      if (!V)
        V = unit(Arg, "rva", "rva");
      if (auto It = Values.find(V); It != Values.end() && It->second == "rva") {
        Rva = V;
        RvaIndex = I;
        ++RvaCount;
      }
      auto *U = llvm::dyn_cast<clang::UnaryOperator>(Arg);
      if (U && U->getOpcode() == clang::UO_AddrOf &&
          alias(decl(stripAllCasts(U->getSubExpr())))) {
        OutExpr = stripAllCasts(U->getSubExpr());
        Out = decl(OutExpr);
        OutIndex = I;
        ++OutCount;
      }
    }
    if (!Out)
      return true;
    auto *Fn = C->getDirectCallee();
    if (!Fn || RvaCount != 1 || OutCount != 1) {
      error(C->getBeginLoc(), "unresolved or ambiguous interface binding");
      return true;
    }
    Classified.insert(OutExpr);
    Bound.insert(Out);
    Bound.insert(Rva);
    auto O = fact("binding", alias(Out), Out->getType(), C->getBeginLoc());
    O["instance"] = Out->getQualifiedNameAsString();
    O["callee"] = Fn->getQualifiedNameAsString();
    O["rva_name"] = Rva->getQualifiedNameAsString();
    O["rva_index"] = RvaIndex;
    O["instance_index"] = OutIndex;
    O["arguments"] = arguments(C);
    A.Report.InterfaceFacts.push_back(std::move(O));
    return true;
  }

  void run() {
    TraverseDecl(A.Ctx.getTranslationUnitDecl());
    auto Start = A.SM.getLocForStartOfFile(A.SM.getMainFileID());
    const auto &Triple = A.Ctx.getTargetInfo().getTriple();
    const bool Mac = A.TargetId == "macos_arm64_v462_9281";
    if (Mac ? !(Triple.isOSDarwin() && Triple.isAArch64())
            : !(Triple.isOSWindows() && Triple.getArch() == llvm::Triple::x86_64))
      error(Start, "compiler target triple disagrees with interface target");
    if (Values.empty())
      error(Start, "missing adopted interface values");
    for (const auto &[D, Kind] : Values) {
      if (!Used.count(D))
        error(D->getLocation(), "unconsumed interface value");
      if (Kind == "rva" && !Bound.count(D))
        error(D->getLocation(), "interface RVA missing binding");
      if (Kind == "slot" && !CalledSlots.count(D))
        error(D->getLocation(), "interface slot missing call");
    }
    for (auto *T : Prototypes)
      if (!UsedPrototypes.count(T))
        error(T->getLocation(), "unconsumed interface prototype");
    for (auto *D : Instances) {
      if (!Bound.count(D))
        error(D->getLocation(), "interface instance missing binding");
      if (!Called.count(D))
        error(D->getLocation(), "interface instance missing call");
      auto It = DependentMembers.find(D->getNameAsString());
      if (It != DependentMembers.end())
        error(It->second, "unresolved dependent interface member");
    }
  }
};
