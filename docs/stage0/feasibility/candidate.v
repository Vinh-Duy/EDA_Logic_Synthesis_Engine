module candidate(input p0, p1, p2, output q0, q1, q2, q3);
  wire neither;
  assign neither = (~p1) & (~p2);
  assign q0 = p0 & (~neither);
  assign q1 = ~p1;
  assign q2 = 1'b0;
  assign q3 = 1'b1;
endmodule
