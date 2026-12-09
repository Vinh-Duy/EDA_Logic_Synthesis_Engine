module tb;
  reg a,b,c;
  wire q0,q1,q2,q3;
  candidate dut(a,b,c,q0,q1,q2,q3);
  integer i;
  initial begin
    for (i=0; i<8; i=i+1) begin
      {a,b,c}=i[2:0];
      #1;
      $display("%b%b%b %b%b%b%b",a,b,c,q0,q1,q2,q3);
    end
  end
endmodule
