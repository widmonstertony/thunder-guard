import SwiftUI
import UIKit

@objc(PGRootFactory) final class RootFactory: NSObject {
    @objc @MainActor static func controller() -> UIViewController {
        #if DEBUG && targetEnvironment(simulator)
        if ProcessInfo.processInfo.arguments.contains("-TestMaps"){TestMaps.run()}
        #endif
        return UIHostingController(rootView:Dashboard())
    }
}

private enum Page:String,CaseIterable,Identifiable {
    case all = "全部 App", active = "已选应用", log = "拦截记录", tools = "系统与进程"
    var id:String {rawValue}
    var symbol:String {
        switch self {
        case .all:return "square.grid.2x2.fill"
        case .active:return "checkmark.shield.fill"
        case .log:return "clock.arrow.circlepath"
        case .tools:return "gearshape.2.fill"
        }
    }
}

struct AppIcon:View {
    let item:Source
    var size:CGFloat = 40
    @State private var image:UIImage?
    private static let icons = NSCache<NSString,UIImage>()
    var body:some View {
        ZStack {
            if let image {
                Image(uiImage:image).resizable().scaledToFit()
            } else {
                let color:Color = item.service ? .gray : .indigo
                LinearGradient(colors:[color.opacity(0.7),color],startPoint:.topLeading,endPoint:.bottomTrailing)
                if item.service {
                    Image(systemName:["bash","zsh"].contains(item.name) ? "terminal.fill":"gearshape.fill")
                        .font(.system(size:size*0.56)).foregroundColor(.white)
                } else {
                    Text(String(item.name.prefix(1))).font(.system(size:size*0.5,weight:.semibold)).foregroundColor(.white)
                }
            }
        }.frame(width:size,height:size)
        .clipShape(RoundedRectangle(cornerRadius:size*0.225,style:.continuous))
        .overlay(RoundedRectangle(cornerRadius:size*0.225,style:.continuous).stroke(Color.primary.opacity(0.08),lineWidth:0.5))
        .onAppear {
            guard !item.bundle.isEmpty else {return}
            let key = item.bundle as NSString
            if let existing = Self.icons.object(forKey:key){image=existing}
            else if let icon = PGApplicationImage(item.bundle){
                Self.icons.setObject(icon,forKey:key)
                image=icon
            }
        }.accessibilityHidden(true)
    }
}

private struct SpeedChart:View {
    var compact=false
    @State private var sample:[CGPoint] = []
    @State private var previous:(TimeInterval,UInt64,UInt64)?
    private let incoming=Color(red:0.02,green:0.52,blue:0.98)
    private let outgoing=Color.orange
    private func rate(_ n:CGFloat?)->String {
        guard let n else {return "—"}
        if n>=1_048_576 {return String(format:"%.1f MB/s",Double(n)/1_048_576)}
        if n>=1024 {return String(format:"%.0f KB/s",Double(n)/1024)}
        return String(format:"%.0f B/s",Double(n))
    }
    private func speed(_ value:CGFloat?,_ title:String,_ icon:String,_ color:Color)->some View{
        VStack(alignment:.leading,spacing:4){
            Label(title,systemImage:icon).font(.subheadline.weight(.medium)).foregroundColor(color)
            Text(rate(value)).font(.system(size:compact ? 18:22,weight:.semibold,design:.rounded)).monospacedDigit().lineLimit(1).minimumScaleFactor(0.6)
        }.frame(maxWidth:.infinity,alignment:.leading)
    }
    var body:some View {
        VStack(spacing:12){
            HStack(spacing:12){
                speed(sample.last?.x,"下载","arrow.down.circle.fill",incoming)
                speed(sample.last?.y,"上传","arrow.up.circle.fill",outgoing)
            }
            if !compact {
            Canvas { ctx,size in
                let w=size.width,h=size.height
                let peak = max(1024,sample.map{max($0.x,$0.y)}.max() ?? 0)*1.1
                for i in 0...3 {
                    var grid=Path()
                    grid.move(to:CGPoint(x:0,y:CGFloat(i)*h/3))
                    grid.addLine(to:CGPoint(x:w,y:CGFloat(i)*h/3))
                    ctx.stroke(grid,with:.color(.secondary.opacity(0.18)),style:StrokeStyle(lineWidth:0.7,dash:[3,3]))
                }
                for isDown in [true,false] {
                    let color = isDown ? incoming : outgoing
                    guard let last=sample.last else {continue}
                    var line=Path()
                    let start=w*CGFloat(60-sample.count)/59
                    for (i,p) in sample.enumerated(){
                        let point=CGPoint(x:start+w*CGFloat(i)/59,y:h*(1-(isDown ? p.x:p.y)/peak))
                        if i==0 {line.move(to:point)}else{line.addLine(to:point)}
                    }
                    var area=line
                    area.addLine(to:CGPoint(x:w,y:h));area.addLine(to:CGPoint(x:start,y:h));area.closeSubpath()
                    ctx.fill(area,with:.linearGradient(Gradient(colors:[color.opacity(0.23),color.opacity(0.015)]),startPoint:.zero,endPoint:CGPoint(x:0,y:h)))
                    ctx.stroke(line,with:.color(color),style:StrokeStyle(lineWidth:1.8,lineCap:.round,lineJoin:.round))
                    let y=h*(1-(isDown ? last.x:last.y)/peak)
                    ctx.fill(Path(ellipseIn:CGRect(x:w-3,y:y-2.5,width:5,height:5)),with:.color(color))
                }
            }.frame(height:56)
            HStack{Text("整机网速 · 最近 60 秒"); Spacer(); Text("现在").lineLimit(1)}.font(.caption).foregroundColor(.secondary)
            }
        }.padding(compact ? 10:16).background(Color(uiColor:.secondarySystemGroupedBackground),in:RoundedRectangle(cornerRadius:18,style:.continuous))
        .onReceive(Timer.publish(every:1,on:.main,in:.common).autoconnect()){ _ in
            guard UIApplication.shared.applicationState == .active else {return}
            let now=ProcessInfo.processInfo.systemUptime, bytes=PGInterfaceBytes()
            guard bytes.count==2 else {previous=nil;sample=[];return}
            let d=bytes[0].uint64Value,u=bytes[1].uint64Value
            defer {previous=(now,d,u)}
            guard let (t,oldD,oldU)=previous,now>t,now-t<3,d>=oldD,u>=oldU else {sample=[];return}
            sample.append(CGPoint(x:Double(d-oldD)/(now-t),y:Double(u-oldU)/(now-t)))
            if sample.count>60 {sample.removeFirst()}
        }
    }
}

private struct ToolsPanel:UIViewControllerRepresentable {
    func makeUIViewController(context:Context)->UIViewController {PGToolsPanel()}
    func updateUIViewController(_ vc:UIViewController,context:Context){}
}

private struct GuardOptions:View {
    @ObservedObject var model:GuardModel
    @Environment(\.dismiss) var dismiss
    var body:some View {
        NavigationStack {
            Form {
                Section {
                    Toggle(isOn:Binding(get:{model.power},set:{model.powerChange($0)})) {
                        Label("系统网络过滤",systemImage:"shield.lefthalf.filled")
                    }.disabled(model.busy || !model.loaded)
                    if let failure=model.saveFailure {
                        Label(failure,systemImage:"exclamationmark.triangle.fill")
                            .font(.subheadline).foregroundColor(.orange).fixedSize(horizontal:false,vertical:true)
                        Button("重新检查系统状态"){model.load()}
                    }
                    if model.power && !model.socketFilter {
                        Text("配置未启用连接过滤。请检查设备管理设置。").foregroundColor(.orange)
                    }
                    if let problem=model.problem {
                        Text("当前无法过滤其他 App。请检查下方的服务状态。").font(.subheadline)
                        Text(problem).font(.footnote).foregroundColor(.orange)
                        Button("重新载入"){model.load()}
                    }
                } footer:{Text("总开关打开后，只有你单独选中的 App 才会检查新连接。关闭护栏窗口不会停用过滤。")}
                Section {
                    if let report=model.lastReport {
                        LabeledContent("最近报告的过滤版本",value:report.build)
                        LabeledContent("最近报告",value:moment(report.seen))
                        if model.build != report.build {
                            Text("最后一条记录来自其他构建，尚不能确认当前版本已运行。").foregroundColor(.orange)
                        }
                    }else{Text("未收到过滤报告。")}
                    LabeledContent("本次打开后已检查的应用",value:"\(model.confirmedCount) / \(model.active.count)")
                } header:{Text("过滤验证")} footer:{Text("请在选中的应用发起新连接。只有收到对应版本的检查记录后才显示已检查。")}
                #if DEBUG
                Section {
                    Label("本机开发测试版",systemImage:"hammer")
                } footer:{Text("仅用于在自己的设备上测试。系统仍需授权，安装后默认不选择任何 App。")}
                #endif
                Section("使用方法"){
                    Label("在「全部」中搜索应用名称。",systemImage:"1.circle.fill")
                    Label("打开右侧开关，拦截 BT 文件上传和下载。",systemImage:"2.circle.fill")
                    Label("回到目标 App 发起新连接，再看「记录」。",systemImage:"3.circle.fill")
                }
                Section {
                    NavigationLink {ToolsPanel().navigationTitle("网络与自测").navigationBarTitleDisplayMode(.inline)} label:{Label("网速、状态栏与自测",systemImage:"waveform.path.ecg")}
                    HStack {Text("版本");Spacer();Text((Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "")+" ("+(Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "")+")").foregroundColor(.secondary)}
                }footer:{Text("检查明文 BT 文件请求和文件块，支持 TCP 和实验性 µTP。加密、私有协议或无法识别来源的连接可能漏过。已识别的流出现数据缺失时也可能被拒绝。")}
            }.navigationTitle("护栏设置").navigationBarTitleDisplayMode(.inline)
            .toolbar {ToolbarItem(placement:.confirmationAction){Button("完成"){dismiss()}}}
        }
    }
}

private func moment(_ date:Date?)->String {
    guard let date else {return "暂无"}
    return date.formatted(date:.abbreviated,time:.standard)
}
@MainActor private func state(_ item:Source,_ model:GuardModel)->String {
    if !item.enabled {return "未开启"}
    if model.busy {return "正在确认"}
    if !model.operational {return "过滤已暂停"}
    return item.confirmed ? "已检查新连接" : "已选择，等待检查"
}
private struct AppSwitch: View {
    @ObservedObject var model: GuardModel
    let item: Source
    let title: String
    @State private var confirm = false
    var body: some View {
        Toggle(isOn:Binding(get:{item.enabled},set:{ enabled in
            if enabled && !model.power { confirm = true }
            else { model.set(item.id,enabled) }
        })) { Label(title,systemImage:"shield") }
            .disabled(!model.canSelect)
            .alert("为「\(item.displayName)」启用系统过滤？",isPresented:$confirm) {
                Button("取消",role:.cancel){}
                Button("继续"){model.enableAndSelect(item)}
            } message: {
                #if PG_ROOTLESS
                Text("开启本机后台过滤，检查选中应用主进程的新连接。只拦可识别的明文 BT 文件传输。无需设置代理，已有选择也会生效。")
                #else
                Text("iOS 可能停用其他内容过滤器。已有的 \(model.active.count) 个选择也会生效。允许后护栏会自动检查新连接，无需设置代理。")
                #endif
            }
    }
}

private struct Details:View {
    let id:String
    @ObservedObject var model:GuardModel
    @Environment(\.dismiss) var dismiss
    var body:some View {
        NavigationStack {
            Form {
                if let item=model.entries.first(where:{$0.id==id}) {
                    Section {
                        HStack(spacing:14){
                            AppIcon(item:item,size:54)
                            VStack(alignment:.leading,spacing:4){
                                Text(item.displayName).font(.headline)
                                Text(state(item,model)).font(.subheadline).foregroundColor(.secondary)
                            }
                        }
                        AppSwitch(model:model,item:item,title:"拦截 BT 文件上传和下载")
                    } footer:{Text(model.operational ? "只检查开启后建立的新连接。若正在下载，请等下一次新连接再核对。" : "打开开关后，请等待服务确认。")}
                    Section {
                        ConnectionMap(sources:[item],title:item.displayName).frame(height:420).listRowInsets(EdgeInsets())
                    }
                    Section("累计记录") {
                        LabeledContent("联网次数",value:"\(item.connections)")
                        LabeledContent("交给护栏检查",value:"\(item.checks)")
                        #if PG_ROOTLESS
                        LabeledContent("BT 上传拦截",value:"\(item.up)")
                        LabeledContent("BT 下载拦截",value:"\(item.down)")
                        #endif
                        LabeledContent("拒绝连接",value:"\(item.drops)")
                        LabeledContent("最近联网",value:moment(item.seen))
                        LabeledContent("最近检查",value:moment(item.checked))
                        LabeledContent("最近拒绝",value:moment(item.dropped))
                    }
                    Section {
                        Text(item.bundle.isEmpty ? item.keys[0] : item.bundle).foregroundColor(.secondary).textSelection(.enabled)
                    }header:{Text("来源标识")}footer:{Text("次数按连接统计，不代表文件数。")}
                }
                if let warning=model.saveFailure {Text(warning).foregroundColor(.orange)}
            }.navigationTitle("应用详情").navigationBarTitleDisplayMode(.inline)
            .toolbar {ToolbarItem(placement:.confirmationAction){Button("完成"){dismiss()}}}
        }
    }
}

private struct FocusApp:Identifiable {let id:String}
private struct Dashboard:View {
    @StateObject private var model = GuardModel()
    @State private var page = Page.all
    @State private var search = ""
    @State private var detail:FocusApp?
    @State private var options = false
    @State private var hideSidebar = false
    @Environment(\.dynamicTypeSize) private var size
    private var rows:[Source] {
        let text=search.trimmingCharacters(in:.whitespacesAndNewlines)
        let list=model.entries.filter {item in
            if !text.isEmpty && !item.searchable.localizedCaseInsensitiveContains(text) {return false}
            switch page {
            case .all: return !item.service || !text.isEmpty
            case .active: return item.enabled
            case .log: return item.drops>0
            case .tools: return item.service
            }
        }
        return page == .log ? list.sorted{($0.dropped ?? .distantPast)>($1.dropped ?? .distantPast)} : list
    }
    @State private var selected:String?
    @State private var showList=false
    @State private var listOptions=false
    @State private var listDetail:FocusApp?
    private var selectedApp:Source? {
        model.entries.first{$0.id==selected}
    }
    private func choose(_ target:Page) {
        search=""
        selected=nil
        page=target
    }
    private var sidebar:some View {
        VStack(alignment:.leading,spacing:10) {
            HStack(spacing:10){
                if let image=UIImage(named:"Icon120.png") {
                    Image(uiImage:image).resizable().frame(width:33,height:33).clipShape(RoundedRectangle(cornerRadius:8))
                }
                Text("TonTon P2PGuard").font(.headline).lineLimit(1).minimumScaleFactor(0.7)
                Spacer()
                Button {if showList {listOptions=true}else{options=true}} label:{Image(systemName:"gearshape").font(.title3).frame(width:38,height:42)}.accessibilityLabel("护栏设置")
            }.padding(.horizontal,4)
            Picker("分类",selection:Binding(get:{page},set:{choose($0)})){
                ForEach(Page.allCases){target in
                    Text(["全部","已选","记录","进程"][Page.allCases.firstIndex(of:target) ?? 0]).tag(target)
                }
            }.pickerStyle(.segmented)
            searchBox
            if page != .all || !model.operational {
                Text(hint).font(.footnote).foregroundColor(.secondary).padding(.horizontal,4)
            }else{
                Text("点名称看路线，开关拦截 BT 上传和下载").font(.caption).foregroundColor(.secondary).padding(.horizontal,4)
            }
            let list=rows
            ScrollView{
                LazyVStack(spacing:3){
                    Button{selected=nil;showList=false}label:{
                        HStack(spacing:12){
                            Image(systemName:"globe.asia.australia.fill").font(.title2).frame(width:34)
                            Text(page == .all && search.isEmpty ? "全部连接" : "当前列表").font(.headline)
                            Spacer()
                            if selected==nil {Image(systemName:"checkmark").font(.subheadline.bold())}
                        }.padding(.horizontal,9).frame(minHeight:46)
                        .foregroundColor(selected==nil ? .white : .blue).contentShape(Rectangle())
                        .background(selected==nil ? Color.blue : Color.clear,in:RoundedRectangle(cornerRadius:12))
                    }.buttonStyle(.plain)
                    if list.isEmpty {empty}
                    ForEach(list){item in
                        HStack(spacing:4){
                            Button {selected=item.id;showList=false} label:{
                                HStack(spacing:10){
                                    AppIcon(item:item,size:34)
                                    VStack(alignment:.leading,spacing:3){
                                        Text(item.displayName).font(.body.weight(.medium)).lineLimit(1).truncationMode(.middle)
                                        Text(page == .log ? "拒绝 \(item.drops) 次" : item.enabled ? state(item,model) : item.places.isEmpty ? "暂无地区记录" : item.places.prefix(2).map(\.title).joined(separator:"、"))
                                            .font(.caption).lineLimit(1).foregroundColor(selected==item.id ? .white.opacity(0.86):.secondary)
                                    }
                                    Spacer(minLength:0)
                                }.frame(minHeight:58).contentShape(Rectangle())
                            }.buttonStyle(.plain)
                            if page != .log {
                                AppSwitch(model:model,item:item,title:item.displayName+" 拦截 BT 文件")
                                    .labelsHidden().tint(.teal).fixedSize()
                            }else{
                                Button {if showList {listDetail=FocusApp(id:item.id)}else{detail=FocusApp(id:item.id)}} label:{Image(systemName:"info.circle").frame(width:44,height:44)}
                            }
                        }.padding(.horizontal,9).foregroundColor(selected==item.id ? .white : .primary)
                            .background(selected==item.id ? Color.blue : Color.clear,in:RoundedRectangle(cornerRadius:12))
                    }
                }
            }.scrollDismissesKeyboard(.immediately).id(page.rawValue)
            .onChange(of:search){_ in selected=nil}
            if !showList && search.isEmpty && !size.isAccessibilitySize {SpeedChart()}
        }.padding(.horizontal,12).padding(.vertical,10).background(.regularMaterial)
    }
    private func header(_ wide:Bool,_ tiny:Bool)->some View {
        HStack(spacing:tiny ? 5:12){
            Button {if wide {withAnimation{hideSidebar.toggle()}}else{showList=true}} label:{
                if wide {Image(systemName:"sidebar.left").font(.title3).frame(width:40,height:44)}
                else {Label("应用",systemImage:"list.bullet").font(.subheadline.bold()).frame(minWidth:58,minHeight:44)}
            }.accessibilityLabel("应用列表")
            if let app=selectedApp {
                Button {detail=FocusApp(id:app.id)}label:{
                    HStack(spacing:7) {
                        if !tiny {AppIcon(item:app,size:30)}
                        Text(app.displayName).font(.headline).lineLimit(1)
                        Image(systemName:"info.circle").foregroundColor(.blue)
                    }
                }.buttonStyle(.plain)
                Button{selected=nil}label:{Image(systemName:"xmark.circle.fill").foregroundColor(.secondary).frame(width:30,height:42)}.accessibilityLabel("返回全部路线")
            } else {
                Text(page == .all && search.isEmpty ? "全部连接" : page.rawValue).font(tiny ? .headline : .title2.bold()).lineLimit(1).minimumScaleFactor(0.8)
            }
            Spacer(minLength:0)
            Button {options=true} label:{
                HStack(spacing:5){
                    Image(systemName:model.operational ? (model.confirmedCount>0 ? "checkmark.shield.fill" : "shield") : "shield.slash")
                    Text(tiny && model.operational ? (model.active.isEmpty ? "未选择" : "已选 \(model.active.count)") : model.state).font(.subheadline.weight(.medium)).lineLimit(1).minimumScaleFactor(0.75)
                    if !tiny { Image(systemName:"chevron.down").font(.caption2.bold()) }
                }.foregroundColor(model.operational ? (model.confirmedCount>0 ? Color.teal : Color.blue) : Color.orange)
                 .padding(.horizontal,tiny ? 6:11).padding(.vertical,8)
                 .background((model.operational ? (model.confirmedCount>0 ? Color.teal : Color.blue) : Color.orange).opacity(0.11),in:Capsule())
                 .frame(minHeight:44)
            }.buttonStyle(.plain).fixedSize(horizontal:true,vertical:false).accessibilityHint("打开护栏设置")
        }
    }
    private var searchBox:some View {
        HStack(spacing:8){
            Image(systemName:"magnifyingglass").foregroundColor(.secondary)
            #if PG_ROOTLESS
            TextField(page == .all ? "搜索名称、拼音或标识" : "搜索"+page.rawValue,text:$search)
                .keyboardType(.asciiCapable)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            #else
            TextField(page == .all ? "搜索 App 或进程" : "搜索"+page.rawValue,text:$search)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            #endif
            if !search.isEmpty {Button {search=""} label:{Image(systemName:"xmark.circle.fill").foregroundColor(.secondary)}.accessibilityLabel("清空搜索")}
        }.padding(.horizontal,12).frame(minHeight:42).background(Color.secondary.opacity(0.10),in:RoundedRectangle(cornerRadius:12))
    }
    private var hint:String {
        if model.busy {return "正在读取系统过滤状态…"}
        if !model.loaded {return "当前无法过滤，请在设置中检查系统权限。"}
        if !model.power {return model.saveFailure ?? "打开 App 旁的开关，首次使用时确认启用过滤。"}
        if !model.socketFilter {return "当前配置没有启用连接过滤。请检查系统配置。"}
        switch page {
        case .all: return "打开 App 右侧的开关，拦截 BT 上传和下载。"
        case .active: return "只检查新连接。点应用名称查看最近检查时间。"
        case .log: return "按最后拒绝时间排列，显示每个来源的累计次数。"
        case .tools: return "这里是后台服务和未匹配的来源，通常无需开启。"
        }
    }
    private var empty:some View {
        VStack(spacing:10){
            Image(systemName:search.isEmpty ? page.symbol : "magnifyingglass").font(.largeTitle).foregroundColor(.secondary)
            Text(!search.isEmpty ? "没有匹配结果" : (page == .active ? "还没有选择 App" : page == .log ? "还没有拒绝记录" : "暂无应用")).font(.headline)
            Text(!search.isEmpty ? "试试应用名或标识。首次联网后，护栏会更新列表。" : page == .log ? "有拒绝记录时会出现在这里。" : page == .all || page == .tools ? "系统提供应用列表或新连接的来源后，会显示在这里。" : "在「全部」中打开应用旁的开关。").font(.subheadline).foregroundColor(.secondary).multilineTextAlignment(.center)
            if !search.isEmpty || page != .all {Button("查看全部 App"){choose(.all)}.buttonStyle(.bordered)}
        }.frame(maxWidth:.infinity).padding(24)
    }
    private var visible:[Source] {
        if let app=selectedApp {return [app]}
        return page == .all && search.isEmpty ? model.entries : rows
    }
    var body:some View {
        GeometryReader {geo in
            let wide=geo.size.width>=780 && geo.size.height>510 && !size.isAccessibilitySize
            let items=visible
            let groups=Destination.merge(items.map(\.places))
            let count=groups.compactMap(\.center).count
            let rejected=groups.reduce(0){$0+$1.rejected}
            HStack(spacing:0){
                if wide && !hideSidebar {sidebar.frame(width:min(320,max(280,geo.size.width*0.28)));Divider()}
                VStack(spacing:7) {
                    header(wide,geo.size.width<500)
                    ConnectionMap(sources:items,title:selectedApp?.displayName ?? page.rawValue,setup:model.operational || model.busy ? nil : {options=true})
                    if !wide && geo.size.height>530 && !size.isAccessibilitySize {
                        if let app=selectedApp {
                            AppSwitch(model:model,item:app,title:"拦截 BT 上传和下载").padding(.horizontal,10).frame(minHeight:52)
                        } else { SpeedChart(compact:true) }
                    }
                    HStack(spacing:12){
                        Text("\(count) 个地区").fontWeight(.semibold)
                        if rejected>0 {Label("拒绝 \(rejected)",systemImage:"hand.raised.fill").foregroundColor(.red)}
                        Spacer(minLength:0)
                        Text(geo.size.width>650 ? "按 IP 估算地区 · 本机为示意起点" : "IP 估算").lineLimit(1)
                    }.font(.caption).foregroundColor(.secondary).padding(.horizontal,5).frame(height:24)
                }.padding(.horizontal,wide ? 14:8).padding(.vertical,6)
            }.background(Color(uiColor:.systemGroupedBackground).ignoresSafeArea())
        }
        .sheet(isPresented:$showList){
            NavigationStack{
                sidebar.navigationTitle("选择应用").navigationBarTitleDisplayMode(.inline)
                    .toolbar {ToolbarItem(placement:.confirmationAction){Button("完成"){showList=false}}}
            }
            .sheet(isPresented:$listOptions){GuardOptions(model:model)}
            .sheet(item:$listDetail){item in Details(id:item.id,model:model)}
        }
        .onAppear {
            model.load()
            #if targetEnvironment(simulator) && DEBUG
            showList=ProcessInfo.processInfo.arguments.contains("-PreviewAppList")
            #endif
        }
        .onReceive(NotificationCenter.default.publisher(for:UIApplication.didBecomeActiveNotification)){ _ in model.load() }
        .onReceive(Timer.publish(every:2,on:.main,in:.common).autoconnect()){ _ in if UIApplication.shared.applicationState == .active {model.refresh()} }
        .sheet(item:$detail){item in Details(id:item.id,model:model)}
        .sheet(isPresented:$options){GuardOptions(model:model)}
        .alert("护栏",isPresented:Binding(get:{model.message != nil},set:{if !$0 {model.message=nil}})){Button("好"){model.message=nil}} message:{Text(model.message ?? "")}
    }
}
