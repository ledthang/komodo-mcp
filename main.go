package main

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "log"
 "net/http"
 "net/url"
 "os"
 "strings"
 "sync"
 "time"

 "github.com/modelcontextprotocol/go-sdk/mcp"
)

type core struct { address,key,secret string }
var slots=make(chan struct{},4)
var client=&http.Client{Timeout:12*time.Second,CheckRedirect:func(*http.Request,[]*http.Request) error{return http.ErrUseLastResponse}}

func(c core) call(ctx context.Context, route string, params any, out any) error {
 select {case slots<-struct{}{}: defer func(){<-slots}();case <-ctx.Done():return ctx.Err()}
 parts:=strings.Split(strings.TrimPrefix(route,"/"),"/");if len(parts)!=2{return errors.New("invalid RPC route")}
 b,err:=json.Marshal(object{"type":parts[1],"params":params});if err!=nil{return err}
 req,err:=http.NewRequestWithContext(ctx,http.MethodPost,c.address+"/"+parts[0],bytes.NewReader(b));if err!=nil{return errors.New("request construction failed")}
 req.Header.Set("Content-Type","application/json")
 req.Header.Set("X-Api-Key",c.key);req.Header.Set("X-Api-Secret",c.secret)
 res,err:=client.Do(req);if err!=nil{return errors.New("Core connection failed or timed out")};defer res.Body.Close()
 if res.StatusCode!=200{return fmt.Errorf("Core HTTP %d",res.StatusCode)}
 data,err:=io.ReadAll(io.LimitReader(res.Body,2*1024*1024+1));if err!=nil{return errors.New("Core response read failed")}
 if len(data)>2*1024*1024{return errors.New("Core response exceeds 2 MiB")}
 if json.Unmarshal(data,out)!=nil{return errors.New("unexpected Core response")}
 return nil
}

type result struct {
 Target string `json:"target"`
 Data any `json:"data,omitempty"`
 Error string `json:"error,omitempty"`
}
type report struct {
 ObservedAt time.Time `json:"observed_at"`
 Results []result `json:"results"`
}
type object=map[string]any
func pick(in object,keys ...string) object {out:=object{};for _,k:=range keys{if v,ok:=in[k];ok{out[k]=v}};return out}
func services(v any) []object {
 out:=[]object{}
 rows,_:=v.([]any)
 for _,row:=range rows{if x,ok:=row.(map[string]any);ok{
  p:=pick(x,"service","name","image","latest_image","state","stack","server")
  p["update_available"]=nil
  if b,ok:=x["update_available"].(bool);ok{p["update_available"]=b}
  out=append(out,p)
 }}
 return out
}
func compact(x object) object {
 p:=pick(x,"name","id","_id","tags")
 if info,ok:=x["info"].(map[string]any);ok{
  q:=pick(info,"state","status","server","server_id","image","version","region","update_available")
  if v,ok:=info["services"];ok{q["services"]=services(v)}
  p["info"]=q
 }
 return p
}
func batch(ctx context.Context, targets []string, f func(context.Context,string)(any,error)) report {
 ctx,cancel:=context.WithTimeout(ctx,40*time.Second);defer cancel()
 r:=report{ObservedAt:time.Now().UTC(),Results:make([]result,len(targets))}
 var wg sync.WaitGroup
 for i,t:=range targets{wg.Add(1);go func(i int,t string){defer wg.Done();v,e:=f(ctx,t);r.Results[i]=result{Target:t,Data:v};if e!=nil{r.Results[i].Error=e.Error()}}(i,t)}
 wg.Wait();return r
}
type inventoryInput struct {Page int `json:"page,omitempty"`; Limit int `json:"limit,omitempty"`}
type servicesInput struct {Stacks []string `json:"stacks"`}
type actionInput struct {Stack string `json:"stack"`; Action string `json:"action"`}
func server(c core)*mcp.Server{
 s:=mcp.NewServer(&mcp.Implementation{Name:"komodo-mcp",Version:"0.1.0-dev"},nil)
 mcp.AddTool(s,&mcp.Tool{Name:"inventory",Description:"Read independent server, stack and deployment pages. Zero-based page; limit 1-50; default 25. Core filters by caller permission. Update flags are cached Core observations."},func(ctx context.Context,_ *mcp.CallToolRequest,in inventoryInput)(*mcp.CallToolResult,report,error){
  if in.Limit==0{in.Limit=25};if in.Page<0||in.Limit<1||in.Limit>50{return nil,report{},errors.New("invalid page or limit")}
  r:=batch(ctx,[]string{"ListServers","ListStacks","ListDeployments"},func(ctx context.Context,t string)(any,error){
   var rows []object
   if err:=c.call(ctx,"/read/"+t,object{"page":in.Page,"limit":in.Limit},&rows);err!=nil{return nil,err}
   out:=make([]object,0,len(rows));for _,x:=range rows{out=append(out,compact(x))}
   return object{"items":out,"page":in.Page,"count":len(out),"possibly_more":len(out)>=in.Limit,"scope":"caller_visible_only"},nil
  });return nil,r,nil
 })
 mcp.AddTool(s,&mcp.Tool{Name:"stack_services",Description:"Read services for 1-20 named stacks, independently. Missing update flags are null (unknown). No Inspect or Execute preflight."},func(ctx context.Context,_ *mcp.CallToolRequest,in servicesInput)(*mcp.CallToolResult,report,error){
  if len(in.Stacks)<1||len(in.Stacks)>20{return nil,report{},errors.New("provide 1-20 stacks")}
  for _,t:=range in.Stacks{if strings.TrimSpace(t)==""{return nil,report{},errors.New("empty stack")}}
  return nil,batch(ctx,in.Stacks,func(ctx context.Context,t string)(any,error){
   var rows []any
   if err:=c.call(ctx,"/read/ListStackServices",object{"stack":t},&rows);err!=nil{return nil,err};return services(rows),nil
  }),nil
 })
 mcp.AddTool(s,&mcp.Tool{Name:"stack_action",Description:"Execute one explicit stack start, stop, restart or deploy. May interrupt service; Core enforces Execute. Returns submission status, not verified completion."},func(ctx context.Context,_ *mcp.CallToolRequest,in actionInput)(*mcp.CallToolResult,object,error){
  actions:=map[string]string{"start":"StartStack","stop":"StopStack","restart":"RestartStack","deploy":"DeployStack"}
  op,ok:=actions[in.Action];if !ok||strings.TrimSpace(in.Stack)==""{return nil,nil,errors.New("invalid action or stack")}
  var out object
  if err:=c.call(ctx,"/execute/"+op,object{"stack":in.Stack},&out);err!=nil{return nil,nil,err}
  return nil,object{"status":"submitted","update":pick(out,"id","_id","status","success","operation")},nil
 })
 return s
}
func main(){
 address:=strings.TrimRight(os.Getenv("KOMODO_ADDRESS"),"/")
 u,err:=url.Parse(address);if err!=nil||u.Host==""||(u.Scheme!="http"&&u.Scheme!="https")||u.User!=nil||u.RawQuery!=""||u.Fragment!=""{log.Fatal("invalid KOMODO_ADDRESS")}
 if listen:=os.Getenv("KOMODO_LISTEN");listen!=""{
  h:=mcp.NewStreamableHTTPHandler(func(r *http.Request)*mcp.Server{return server(core{address,r.Header.Get("X-Api-Key"),r.Header.Get("X-Api-Secret")})},&mcp.StreamableHTTPOptions{Stateless:true})
  mux:=http.NewServeMux()
  mux.HandleFunc("/mcp",func(w http.ResponseWriter,r *http.Request){
   if r.Header.Get("X-Api-Key")==""||r.Header.Get("X-Api-Secret")==""{http.Error(w,"credentials required",401);return}
   r.Body=http.MaxBytesReader(w,r.Body,128*1024)
   h.ServeHTTP(w,r)
  })
  srv:=&http.Server{Addr:listen,Handler:mux,ReadHeaderTimeout:5*time.Second,ReadTimeout:15*time.Second,WriteTimeout:60*time.Second,IdleTimeout:30*time.Second}
  log.Fatal(srv.ListenAndServe())
 }
 c:=core{address,os.Getenv("KOMODO_API_KEY"),os.Getenv("KOMODO_API_SECRET")}
 if c.key==""||c.secret==""{log.Fatal("Core credentials required")}
 if err:=server(c).Run(context.Background(),&mcp.StdioTransport{});err!=nil{log.Fatal("MCP transport stopped")}
}
