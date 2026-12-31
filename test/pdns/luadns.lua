refused_ede15 = newDN("refused.ede15.ftl")
nxdomain_ede15 = newDN("nxdomain.ede15.ftl")
null_ede15 = newDN("null.ede15.ftl")
slow_cname = newDN("slow-cname.ftl")
slow_blocked = newDN("slow-blocked.ftl")
cname_inspect = newDN("cname-inspect.ftl")
ede_answer = newDN("ede-answer.ftl")
ede_nxdomain = newDN("ede-nxdomain.ftl")


-- this hook is called before doing any resolving
function preresolve(dq)
        pdnslog("Got question for "..dq.qname:toString().." from "..dq.remoteaddr:toString().." to "..dq.localaddr:toString())

        if dq.qname == refused_ede15 then
                pdnslog("Blocking REFUSED + EDE 15 for "..dq.qname:toString())
                -- Set EDE 15 in response
                dq.extendedErrorCode = 15
                -- Set REFUSED in response
                dq.rcode = pdns.REFUSED
                return true
        end

        if dq.qname == nxdomain_ede15 then
                pdnslog("Blocking NXDOMAIN + EDE 15 for "..dq.qname:toString())
                -- Set EDE 15 in response
                dq.extendedErrorCode = 15
                -- Set NXDOMAIN in response
                dq.rcode = pdns.NXDOMAIN
                return true
        end

        if dq.qname == null_ede15 then
                pdnslog("Blocking NULL + EDE 15 for "..dq.qname:toString())
                -- Set EDE 15 in response
                dq.extendedErrorCode = 15
                -- Add a NULL RR to the response
                dq:addAnswer(pdns.A, "0.0.0.0")
                dq:addAnswer(pdns.AAAA, "::")
                return true
        end

        if dq.qname == ede_answer then
                pdnslog("Answering with an address and EDE 18 for "..dq.qname:toString())
                dq.extendedErrorCode = 18
                dq:addAnswer(pdns.A, "192.0.2.18")
                return true
        end

        if dq.qname == ede_nxdomain then
                pdnslog("Answering NXDOMAIN with EDE 18 for "..dq.qname:toString())
                dq.extendedErrorCode = 18
                dq.rcode = pdns.NXDOMAIN
                return true
        end

        if dq.qname:isPartOf(slow_cname) then
                -- Give dnsmasq time to combine the clients' UDP questions
                local start = os.clock()
                while os.clock() - start < 0.3 do end
                dq:addAnswer(pdns.CNAME, "gravity.ftl.")
                return true
        end

        if dq.qname:isPartOf(slow_blocked) then
                pdnslog("Holding back a large answer with a blocking address for "..dq.qname:toString())
                -- Hold the answer back for half a second so an identical
                -- query arriving meanwhile is attached to this one
                local start = os.clock()
                while os.clock() - start < 0.5 do end
                -- Too large for a requestor without EDNS(0): 41 A records
                dq:addAnswer(pdns.A, "146.112.61.104")
                for i = 1, 40 do
                        dq:addAnswer(pdns.A, "10.0.0."..i)
                end
                -- Do not answer the next query from the packet cache
                dq.variable = true
                return true
        end

        if dq.qname:isPartOf(cname_inspect) then
                -- A CNAME to a long name of its own under cname-reply.ftl
                local label = dq.qname:toString():match("^[^.]+")
                local long = string.rep("x", 60)
                dq:addAnswer(pdns.CNAME, label.."."..long.."."..long.."."..long..".inspected.cname-reply.ftl.")
                return true
        end

        -- as we do not set dq.variable, our decision here will be cached

        return false
end
